import { createHash } from "crypto";
import http from "http";
import request from "supertest";

jest.mock("./mcpHandler", () => ({
  McpHandler: jest.fn().mockImplementation(() => ({
    handleRequest: jest.fn().mockImplementation((_req: unknown, res: { status: (c: number) => { json: (b: unknown) => void } }) => {
      res.status(200).json({ ok: true });
    }),
    isSessionlessRequest: jest.fn().mockResolvedValue(false),
    registerTool: jest.fn().mockReturnValue(jest.fn()),
    registerToolDefinition: jest.fn().mockReturnValue(jest.fn()),
    registerResource: jest.fn().mockReturnValue(jest.fn()),
    registerResourceTemplate: jest.fn().mockReturnValue(jest.fn()),
    registerPrompt: jest.fn().mockReturnValue(jest.fn()),
    close: jest.fn(),
  })),
}));

import RequestHandler from "./requestHandler";
import { LocalRestApiSettings } from "./types";
import { AuthenticationFailureLimit } from "./constants";
import {
  AllowedRedirectUris,
  AuthorizationCodeTtlMs,
  MaximumPendingAuthorizationCodes,
  OAuthAuthorizationServer,
  publicBaseUrl,
} from "./oauth";
import { App, PluginManifest } from "../mocks/obsidian";

const API_KEY = "my api key";
const CALLBACK = AllowedRedirectUris[0];
const CLIENT_ID = "obsidian";
const VERIFIER = "a-sufficiently-long-pkce-code-verifier-0123456789abcdef";
const CHALLENGE = createHash("sha256")
  .update(VERIFIER)
  .digest("base64")
  .replace(/\+/g, "-")
  .replace(/\//g, "_")
  .replace(/=+$/, "");

describe("OAuth for remote MCP connectors", () => {
  let settings: LocalRestApiSettings;
  let handler: RequestHandler;
  let server: http.Server;

  beforeEach(() => {
    settings = {
      apiKey: API_KEY,
      port: 1,
      insecurePort: 2,
      enableInsecureServer: false,
      enableOAuth: true,
    };
    // @ts-ignore: the mock App is close enough.
    handler = new RequestHandler(new App(), new PluginManifest(), settings);
    handler.setupRouter();
    server = http.createServer(handler.api);
  });

  afterEach(() => {
    server.close();
    handler.dispose();
  });

  function authorizeQuery(overrides: Record<string, string | undefined> = {}): Record<string, string> {
    const query: Record<string, string | undefined> = {
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: CALLBACK,
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      state: "xyz",
      ...overrides,
    };
    return Object.fromEntries(Object.entries(query).filter(([, v]) => v !== undefined));
  }

  async function obtainCode(overrides: Record<string, string | undefined> = {}): Promise<string> {
    const result = await request(server).get("/oauth/authorize").query(authorizeQuery(overrides)).expect(302);
    const location = new URL(result.header.location);
    const code = location.searchParams.get("code");
    if (!code) throw new Error(`no code in ${result.header.location}`);
    return code;
  }

  function tokenRequest(fields: Record<string, string | undefined>) {
    const body = Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined)) as Record<string, string>;
    return request(server).post("/oauth/token").type("form").send(body);
  }

  function exchange(code: string, overrides: Record<string, string | undefined> = {}) {
    return tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: VERIFIER,
      client_id: CLIENT_ID,
      client_secret: API_KEY,
      ...overrides,
    });
  }

  describe("while disabled", () => {
    beforeEach(() => {
      delete settings.enableOAuth;
    });

    test("serves none of the OAuth routes", async () => {
      await request(server).get("/.well-known/oauth-authorization-server").expect(401);
      await request(server).get("/.well-known/oauth-protected-resource").expect(401);
      await request(server).get("/oauth/authorize").query(authorizeQuery()).expect(401);
      await tokenRequest({ grant_type: "authorization_code" }).expect(401);
    });

    test("does not advertise resource metadata on an MCP 401", async () => {
      const result = await request(server).post("/mcp/").expect(401);
      expect(result.header["www-authenticate"]).toBeUndefined();
    });
  });

  describe("discovery", () => {
    test("authorization server metadata names this server's endpoints", async () => {
      const result = await request(server).get("/.well-known/oauth-authorization-server").expect(200);
      const base = `http://${result.req.getHeader("host")}`;
      expect(result.body).toMatchObject({
        issuer: base,
        authorization_endpoint: `${base}/oauth/authorize`,
        token_endpoint: `${base}/oauth/token`,
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
      });
      expect(result.body.token_endpoint_auth_methods_supported).toEqual(
        expect.arrayContaining(["client_secret_post", "client_secret_basic"]),
      );
    });

    test("the OpenID discovery path serves the same metadata", async () => {
      // Pinned, because supertest listens on a fresh port for every request.
      const oauth = await request(server).get("/.well-known/oauth-authorization-server").set("Host", "vault.test").expect(200);
      const openid = await request(server).get("/.well-known/openid-configuration").set("Host", "vault.test").expect(200);
      expect(openid.body).toEqual(oauth.body);
    });

    test("protected resource metadata names the MCP endpoint, with or without a path suffix", async () => {
      const base = "http://vault.test";
      const root = await request(server).get("/.well-known/oauth-protected-resource").set("Host", "vault.test").expect(200);
      expect(root.body).toMatchObject({ resource: `${base}/mcp/`, authorization_servers: [base] });
      const suffixed = await request(server).get("/.well-known/oauth-protected-resource/mcp").set("Host", "vault.test").expect(200);
      expect(suffixed.body.resource).toBe(`${base}/mcp`);
    });

    test("URLs follow the forwarded protocol and host of a tunnel", async () => {
      const result = await request(server)
        .get("/.well-known/oauth-authorization-server")
        .set("X-Forwarded-Proto", "https")
        .set("X-Forwarded-Host", "vault.example.com")
        .expect(200);
      expect(result.body.issuer).toBe("https://vault.example.com");
      expect(result.body.token_endpoint).toBe("https://vault.example.com/oauth/token");
    });

    test("an MCP 401 points at the protected resource metadata", async () => {
      const result = await request(server)
        .post("/mcp/")
        .set("X-Forwarded-Proto", "https")
        .set("X-Forwarded-Host", "vault.example.com")
        .expect(401);
      expect(result.header["www-authenticate"]).toBe(
        'Bearer resource_metadata="https://vault.example.com/.well-known/oauth-protected-resource/mcp/"',
      );
    });
  });

  describe("authorize", () => {
    test("redirects to the callback with a code and the caller's state", async () => {
      const result = await request(server).get("/oauth/authorize").query(authorizeQuery()).expect(302);
      const location = new URL(result.header.location);
      expect(`${location.origin}${location.pathname}`).toBe(CALLBACK);
      expect(location.searchParams.get("state")).toBe("xyz");
      expect(location.searchParams.get("code")).toMatch(/^[A-Za-z0-9_-]{40,}$/);
    });

    test("accepts each of Claude's callbacks", async () => {
      for (const uri of AllowedRedirectUris) {
        const result = await request(server).get("/oauth/authorize").query(authorizeQuery({ redirect_uri: uri })).expect(302);
        expect(result.header.location.startsWith(`${uri}?`)).toBe(true);
      }
    });

    test("refuses an unrecognised redirect_uri without redirecting to it", async () => {
      const result = await request(server)
        .get("/oauth/authorize")
        .query(authorizeQuery({ redirect_uri: "https://attacker.example/callback" }))
        .expect(400);
      expect(result.header.location).toBeUndefined();
    });

    test("refuses a request with no client_id", async () => {
      await request(server).get("/oauth/authorize").query(authorizeQuery({ client_id: undefined })).expect(400);
    });

    test("sends an error back to the callback when PKCE is missing", async () => {
      const result = await request(server)
        .get("/oauth/authorize")
        .query(authorizeQuery({ code_challenge: undefined }))
        .expect(302);
      const location = new URL(result.header.location);
      expect(location.searchParams.get("error")).toBe("invalid_request");
      expect(location.searchParams.get("code")).toBeNull();
      expect(location.searchParams.get("state")).toBe("xyz");
    });

    test("refuses the plain PKCE method", async () => {
      const result = await request(server)
        .get("/oauth/authorize")
        .query(authorizeQuery({ code_challenge_method: "plain" }))
        .expect(302);
      expect(new URL(result.header.location).searchParams.get("error")).toBe("invalid_request");
    });

    test("sends unsupported_response_type for anything but code", async () => {
      const result = await request(server)
        .get("/oauth/authorize")
        .query(authorizeQuery({ response_type: "token" }))
        .expect(302);
      expect(new URL(result.header.location).searchParams.get("error")).toBe("unsupported_response_type");
    });
  });

  describe("token", () => {
    test("exchanges a code for the API key as a bearer token", async () => {
      const result = await exchange(await obtainCode()).expect(200);
      expect(result.body).toEqual({ access_token: API_KEY, token_type: "Bearer" });
      expect(result.header["cache-control"]).toBe("no-store");
    });

    test("the issued token authenticates the MCP endpoint", async () => {
      const result = await exchange(await obtainCode()).expect(200);
      await request(server).post("/mcp/").set("Authorization", `Bearer ${result.body.access_token}`).expect(200);
    });

    test("accepts client credentials in an Authorization: Basic header", async () => {
      const basic = Buffer.from(`${CLIENT_ID}:${encodeURIComponent(API_KEY)}`).toString("base64");
      const result = await exchange(await obtainCode(), { client_id: undefined, client_secret: undefined })
        .set("Authorization", `Basic ${basic}`)
        .expect(200);
      expect(result.body.access_token).toBe(API_KEY);
    });

    test("refuses a wrong client secret with invalid_client", async () => {
      const result = await exchange(await obtainCode(), { client_secret: "not-the-key" }).expect(401);
      expect(result.body.error).toBe("invalid_client");
    });

    test("refuses a missing client secret with invalid_client", async () => {
      const result = await exchange(await obtainCode(), { client_secret: undefined }).expect(401);
      expect(result.body.error).toBe("invalid_client");
    });

    test("challenges a wrong Basic credential", async () => {
      const basic = Buffer.from(`${CLIENT_ID}:wrong`).toString("base64");
      const result = await exchange(await obtainCode(), { client_id: undefined, client_secret: undefined })
        .set("Authorization", `Basic ${basic}`)
        .expect(401);
      expect(result.header["www-authenticate"]).toMatch(/^Basic /);
    });

    test("refuses every grant type but authorization_code", async () => {
      const result = await exchange(await obtainCode(), { grant_type: "client_credentials" }).expect(400);
      expect(result.body.error).toBe("unsupported_grant_type");
    });

    test("a code can be redeemed only once", async () => {
      const code = await obtainCode();
      await exchange(code).expect(200);
      const again = await exchange(code).expect(400);
      expect(again.body.error).toBe("invalid_grant");
    });

    test("a failed redemption spends the code", async () => {
      const code = await obtainCode();
      await exchange(code, { code_verifier: "wrong-verifier" }).expect(400);
      await exchange(code).expect(400);
    });

    test("refuses a code_verifier that does not match the challenge", async () => {
      const result = await exchange(await obtainCode(), { code_verifier: "wrong-verifier" }).expect(400);
      expect(result.body.error).toBe("invalid_grant");
    });

    test("refuses a redirect_uri different from the authorization request's", async () => {
      const code = await obtainCode({ redirect_uri: AllowedRedirectUris[0] });
      const result = await exchange(code, { redirect_uri: AllowedRedirectUris[1] }).expect(400);
      expect(result.body.error).toBe("invalid_grant");
    });

    test("refuses a code issued to another client", async () => {
      const result = await exchange(await obtainCode(), { client_id: "someone-else" }).expect(400);
      expect(result.body.error).toBe("invalid_grant");
    });

    test("refuses an unknown code", async () => {
      const result = await exchange("made-up").expect(400);
      expect(result.body.error).toBe("invalid_grant");
    });

    test("a changed API key invalidates the secret", async () => {
      const code = await obtainCode();
      settings.apiKey = "rotated";
      await exchange(code).expect(401);
    });

    test("wrong client secrets count toward the failed-authentication throttle", async () => {
      for (let i = 0; i < AuthenticationFailureLimit; i++) {
        await exchange("anything", { client_secret: "not-the-key" }).expect(401);
      }
      await exchange("anything", { client_secret: "not-the-key" }).expect(429);
    });

    test("token requests with the right secret are never throttled", async () => {
      for (let i = 0; i < AuthenticationFailureLimit + 2; i++) {
        await exchange(await obtainCode()).expect(200);
      }
    });
  });
});

describe("OAuthAuthorizationServer code store", () => {
  function codeFrom(location: string): string {
    return new URL(location).searchParams.get("code");
  }

  test("codes expire", async () => {
    let clock = 1_000_000;
    const oauth = new OAuthAuthorizationServer(() => true, () => API_KEY, () => clock);
    const express = (await import("express")).default;
    const app = express();
    app.use(oauth.router((_req, _res, next) => next()));
    const authorize = await request(app)
      .get("/oauth/authorize")
      .query({ response_type: "code", client_id: CLIENT_ID, redirect_uri: CALLBACK, code_challenge: CHALLENGE, code_challenge_method: "S256" })
      .expect(302);
    clock += AuthorizationCodeTtlMs + 1;
    const result = await request(app)
      .post("/oauth/token")
      .type("form")
      .send({ grant_type: "authorization_code", code: codeFrom(authorize.header.location), redirect_uri: CALLBACK, code_verifier: VERIFIER, client_id: CLIENT_ID, client_secret: API_KEY })
      .expect(400);
    expect(result.body.error).toBe("invalid_grant");
  });

  test("holds a bounded number of codes, dropping the oldest", async () => {
    const oauth = new OAuthAuthorizationServer(() => true, () => API_KEY);
    const express = (await import("express")).default;
    const app = express();
    app.use(oauth.router((_req, _res, next) => next()));
    const query = { response_type: "code", client_id: CLIENT_ID, redirect_uri: CALLBACK, code_challenge: CHALLENGE, code_challenge_method: "S256" };
    const first = codeFrom((await request(app).get("/oauth/authorize").query(query)).header.location);
    let last = "";
    for (let i = 0; i < MaximumPendingAuthorizationCodes; i++) {
      last = codeFrom((await request(app).get("/oauth/authorize").query(query)).header.location);
    }
    const token = (code: string) =>
      request(app)
        .post("/oauth/token")
        .type("form")
        .send({ grant_type: "authorization_code", code, redirect_uri: CALLBACK, code_verifier: VERIFIER, client_id: CLIENT_ID, client_secret: API_KEY });
    await token(first).expect(400);
    await token(last).expect(200);
  });
});

describe("publicBaseUrl", () => {
  function fakeRequest(headers: Record<string, string>, protocol = "http") {
    const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
    return { protocol, get: (name: string) => lower[name.toLowerCase()] } as unknown as Parameters<typeof publicBaseUrl>[0];
  }

  test("uses the Host header and request protocol by default", () => {
    expect(publicBaseUrl(fakeRequest({ host: "127.0.0.1:27123" }))).toBe("http://127.0.0.1:27123");
  });

  test("prefers the first forwarded value", () => {
    expect(
      publicBaseUrl(fakeRequest({ host: "127.0.0.1:27123", "x-forwarded-proto": "https, http", "x-forwarded-host": "a.example, b.example" })),
    ).toBe("https://a.example");
  });

  test("ignores a forwarded host or protocol that is not a plain value", () => {
    expect(
      publicBaseUrl(fakeRequest({ host: "127.0.0.1:27123", "x-forwarded-proto": "javascript", "x-forwarded-host": 'evil" x="' })),
    ).toBe("http://127.0.0.1:27123");
  });
});
