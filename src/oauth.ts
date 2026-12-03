import { createHash, randomBytes } from "crypto";
import express from "express";
import { constantTimeEquals } from "./utils";

/**
 * A minimal OAuth 2.1 authorization server, so that clients which can only
 * authenticate a remote MCP server through OAuth -- claude.ai's custom connectors
 * among them -- can reach `/mcp/`.
 *
 * There are no user accounts to sign in to, so the API key is the credential. The
 * client presents it as its *client secret* at the token endpoint, and the access
 * token it receives is the API key itself, which `/mcp/` already accepts as a bearer
 * token. Nothing new has to be stored or revoked: changing the API key invalidates
 * every token ever issued.
 *
 * Because the secret is checked at the token endpoint, the authorization endpoint
 * approves every well-formed request without a login page. That is safe for two
 * reasons. A code is redeemable only together with the client secret and the PKCE
 * verifier the client generated, so whoever triggers an authorization learns nothing
 * from it. And a code is only ever sent to one of {@link AllowedRedirectUris}, so it
 * never lands anywhere an attacker chose.
 *
 * Off unless `enableOAuth` is set: the router passes every request through while it is
 * off, and the server behaves exactly as it did before this existed.
 */

/** Where an authorization code may be delivered: Claude's connector callbacks. */
export const AllowedRedirectUris: readonly string[] = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

/** How long an authorization code stays redeemable. */
export const AuthorizationCodeTtlMs = 2 * 60 * 1000;

/**
 * The most codes held at once. The authorization endpoint answers anyone, so without a
 * bound a caller could grow this map until Obsidian ran out of memory; past it the
 * oldest code is dropped, which costs a legitimate client at most a retried sign-in.
 */
export const MaximumPendingAuthorizationCodes = 100;

interface PendingCode {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  expiresAt: number;
}

interface ClientCredentials {
  clientId?: string;
  clientSecret?: string;
  /** Whether they came in an `Authorization: Basic` header rather than the body. */
  basic: boolean;
}

/**
 * The origin clients reach this server at, for the URLs the metadata documents name.
 *
 * Behind a tunnel or reverse proxy the request arrives over plain HTTP from localhost,
 * so the forwarded headers are what say how the client actually addressed it. These
 * values are only ever echoed back as URLs; nothing about authentication depends on
 * them, so a client that forges them misleads only itself.
 */
export function publicBaseUrl(req: express.Request): string {
  const first = (value: string | undefined) => value?.split(",")[0]?.trim() || undefined;
  const forwardedProto = first(req.get("x-forwarded-proto"));
  const proto = forwardedProto === "http" || forwardedProto === "https" ? forwardedProto : req.protocol;
  const forwardedHost = first(req.get("x-forwarded-host"));
  const host = [forwardedHost, req.get("host")].find(
    (candidate) => candidate !== undefined && /^[A-Za-z0-9.\-:[\]]+$/.test(candidate),
  );
  return `${proto}://${host ?? "127.0.0.1"}`;
}

function base64Url(buffer: Buffer): string {
  return buffer.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function firstString(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

export class OAuthAuthorizationServer {
  private readonly codes = new Map<string, PendingCode>();
  private readonly tokenRequests = new WeakSet<express.Request>();

  constructor(
    private readonly isEnabled: () => boolean,
    private readonly getApiKey: () => string | undefined,
    private readonly now: () => number = Date.now,
  ) {}

  /**
   * The routes: discovery documents under `/.well-known/`, and `/oauth/authorize` and
   * `/oauth/token`. `throttle` guards the token endpoint, the one place here a
   * credential is checked; see {@link clientSecretIsRejected}.
   */
  router(throttle: express.RequestHandler): express.Router {
    const router = express.Router();
    router.use((req, res, next) => {
      if (!this.isEnabled()) {
        next("router");
        return;
      }
      next();
    });

    // RFC 9728. Clients ask at the root, or with the protected resource's path
    // appended (`/.well-known/oauth-protected-resource/mcp/` for `/mcp/`).
    router.get(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/*"], (req, res) => {
      const base = publicBaseUrl(req);
      const suffix = (req.params as Record<string, string | undefined>)[0];
      res.json({
        resource: suffix ? `${base}/${suffix}` : `${base}/mcp/`,
        authorization_servers: [base],
        bearer_methods_supported: ["header"],
      });
    });

    // RFC 8414. Some clients only look for the OpenID Connect discovery document, so the
    // same metadata is served there too; nothing about it is OpenID-specific.
    router.get(["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"], (req, res) => {
      const base = publicBaseUrl(req);
      res.json({
        issuer: base,
        authorization_endpoint: `${base}/oauth/authorize`,
        token_endpoint: `${base}/oauth/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
      });
    });

    router.get("/oauth/authorize", (req, res) => this.authorize(req, res));

    router.post(
      "/oauth/token",
      express.urlencoded({ extended: false, limit: "16kb" }),
      (req, _res, next) => {
        this.tokenRequests.add(req);
        next();
      },
      throttle,
      (req, res) => this.token(req, res),
    );

    return router;
  }

  /** Whether the throttle should treat this request by {@link clientSecretIsRejected}. */
  isTokenRequest(req: express.Request): boolean {
    return this.tokenRequests.has(req);
  }

  /**
   * Whether a token request presents a client secret that is not the API key: what the
   * failed-authentication throttle counts here. A request with no secret has made no
   * guess and is not counted, just as a request with no bearer header is not.
   */
  clientSecretIsRejected(req: express.Request): boolean {
    const { clientSecret } = this.clientCredentials(req);
    if (clientSecret === undefined) return false;
    return !this.secretIsValid(clientSecret);
  }

  /** Drop every outstanding authorization code. */
  dispose(): void {
    this.codes.clear();
  }

  private secretIsValid(secret: string): boolean {
    const apiKey = this.getApiKey();
    return !!apiKey && constantTimeEquals(secret, apiKey);
  }

  private authorize(req: express.Request, res: express.Response): void {
    const clientId = firstString(req.query.client_id);
    const redirectUri = firstString(req.query.redirect_uri);
    // Problems with the redirect target itself are shown here rather than sent there
    // (RFC 6749 4.1.2.1): an unrecognised redirect_uri is exactly where a code must not go.
    if (!redirectUri || !AllowedRedirectUris.includes(redirectUri)) {
      res
        .status(400)
        .type("text/plain")
        .send(`redirect_uri must be one of: ${AllowedRedirectUris.join(", ")}`);
      return;
    }
    if (!clientId) {
      res.status(400).type("text/plain").send("client_id is required.");
      return;
    }

    const target = new URL(redirectUri);
    const state = firstString(req.query.state);
    if (state !== undefined) target.searchParams.set("state", state);
    const fail = (error: string, description: string) => {
      target.searchParams.set("error", error);
      target.searchParams.set("error_description", description);
      res.redirect(302, target.toString());
    };

    if (req.query.response_type !== "code") {
      fail("unsupported_response_type", "Only response_type=code is supported.");
      return;
    }
    const codeChallenge = firstString(req.query.code_challenge);
    if (!codeChallenge || req.query.code_challenge_method !== "S256") {
      fail("invalid_request", "PKCE with code_challenge_method=S256 is required.");
      return;
    }

    const code = base64Url(randomBytes(32));
    this.storeCode(code, {
      clientId,
      redirectUri,
      codeChallenge,
      expiresAt: this.now() + AuthorizationCodeTtlMs,
    });
    target.searchParams.set("code", code);
    res.redirect(302, target.toString());
  }

  private storeCode(code: string, pending: PendingCode): void {
    const now = this.now();
    for (const [key, value] of this.codes) {
      if (value.expiresAt <= now) this.codes.delete(key);
    }
    // A Map iterates in insertion order, so the first keys are the oldest codes.
    for (const key of this.codes.keys()) {
      if (this.codes.size < MaximumPendingAuthorizationCodes) break;
      this.codes.delete(key);
    }
    this.codes.set(code, pending);
  }

  private clientCredentials(req: express.Request): ClientCredentials {
    const header = req.get("authorization");
    if (header && /^basic /i.test(header)) {
      const decoded = Buffer.from(header.slice(6).trim(), "base64").toString("utf8");
      const separator = decoded.indexOf(":");
      if (separator !== -1) {
        // RFC 6749 2.3.1: both halves are form-urlencoded before being joined.
        const decode = (value: string) => {
          try {
            return decodeURIComponent(value.replace(/\+/g, " "));
          } catch {
            return value;
          }
        };
        return {
          clientId: decode(decoded.slice(0, separator)),
          clientSecret: decode(decoded.slice(separator + 1)),
          basic: true,
        };
      }
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    return {
      clientId: firstString(body.client_id),
      clientSecret: firstString(body.client_secret),
      basic: false,
    };
  }

  private token(req: express.Request, res: express.Response): void {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    const error = (status: number, code: string, description: string) => {
      res.status(status).json({ error: code, error_description: description });
    };

    const credentials = this.clientCredentials(req);
    if (credentials.clientSecret === undefined || !this.secretIsValid(credentials.clientSecret)) {
      if (credentials.basic) res.setHeader("WWW-Authenticate", 'Basic realm="Obsidian Local REST API"');
      error(401, "invalid_client", "The client secret must be this vault's API key.");
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    if (body.grant_type !== "authorization_code") {
      error(400, "unsupported_grant_type", "Only grant_type=authorization_code is supported.");
      return;
    }
    const code = firstString(body.code);
    const pending = code !== undefined ? this.codes.get(code) : undefined;
    // Spent on first presentation, successful or not, so a code cannot be tried twice.
    if (code !== undefined) this.codes.delete(code);
    if (!pending || pending.expiresAt <= this.now()) {
      error(400, "invalid_grant", "The authorization code is unknown, expired, or already used.");
      return;
    }
    const clientId = credentials.clientId ?? firstString(body.client_id);
    if (clientId !== pending.clientId) {
      error(400, "invalid_grant", "The authorization code was issued to a different client.");
      return;
    }
    if (firstString(body.redirect_uri) !== pending.redirectUri) {
      error(400, "invalid_grant", "redirect_uri does not match the authorization request.");
      return;
    }
    const verifier = firstString(body.code_verifier);
    const challenge = verifier !== undefined ? base64Url(createHash("sha256").update(verifier).digest()) : undefined;
    if (challenge === undefined || !constantTimeEquals(challenge, pending.codeChallenge)) {
      error(400, "invalid_grant", "code_verifier does not match the code_challenge.");
      return;
    }

    res.json({ access_token: this.getApiKey(), token_type: "Bearer" });
  }
}
