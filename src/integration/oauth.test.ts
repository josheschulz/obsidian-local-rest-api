/**
 * Integration tests for the OAuth flow that lets claude.ai custom connectors reach
 * `/mcp/` by presenting the API key as their client secret.
 *
 * They need "Enable OAuth for remote MCP connectors" turned on in the running plugin,
 * which is off by default, so they opt in: set OBSIDIAN_OAUTH=1 to run them.
 *
 * Only one wrong client secret is sent, so the run stays well clear of the
 * failed-authentication throttle.
 */

import { createHash, randomBytes } from "crypto";

import { API_KEY, BASE_URL, ensureServerReachable, unauthFetch } from "./client";

const run = process.env.OBSIDIAN_OAUTH === "1" ? describe : describe.skip;

const CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const CLIENT_ID = "obsidian-integration-test";

function base64Url(buffer: Buffer): string {
  return buffer.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pkce(): { verifier: string; challenge: string } {
  const verifier = base64Url(randomBytes(32));
  return { verifier, challenge: base64Url(createHash("sha256").update(verifier).digest()) };
}

async function authorize(challenge: string, redirectUri = CALLBACK): Promise<Response> {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "integration",
  });
  return unauthFetch(`/oauth/authorize?${query}`, { redirect: "manual" });
}

async function obtainCode(challenge: string): Promise<string> {
  const res = await authorize(challenge);
  expect(res.status).toBe(302);
  const location = new URL(res.headers.get("location") ?? "");
  expect(`${location.origin}${location.pathname}`).toBe(CALLBACK);
  expect(location.searchParams.get("state")).toBe("integration");
  const code = location.searchParams.get("code");
  expect(code).toBeTruthy();
  return code;
}

function token(fields: Record<string, string>): Promise<Response> {
  return unauthFetch("/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
}

beforeAll(async () => {
  await ensureServerReachable();
});

run("OAuth for remote MCP connectors", () => {
  test("discovery documents name this server's endpoints", async () => {
    const res = await unauthFetch("/.well-known/oauth-authorization-server");
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.issuer).toBe(BASE_URL);
    expect(body.token_endpoint).toBe(`${body.issuer as string}/oauth/token`);
    expect(body.code_challenge_methods_supported).toEqual(["S256"]);

    const resource = await unauthFetch("/.well-known/oauth-protected-resource/mcp/");
    expect(resource.status).toBe(200);
    expect(((await resource.json()) as { resource: string }).resource).toBe(`${body.issuer as string}/mcp/`);
  });

  test("an unauthenticated MCP request points at the resource metadata", async () => {
    const res = await unauthFetch("/mcp/", { method: "POST" });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(
      `Bearer resource_metadata="${BASE_URL}/.well-known/oauth-protected-resource/mcp/"`,
    );
  });

  test("the full flow yields a token that authenticates", async () => {
    const { verifier, challenge } = pkce();
    const code = await obtainCode(challenge);
    const res = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: verifier,
      client_id: CLIENT_ID,
      client_secret: API_KEY,
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { access_token: string; token_type: string };
    expect(body.token_type).toBe("Bearer");

    const root = await unauthFetch("/", { headers: { Authorization: `Bearer ${body.access_token}` } });
    expect(((await root.json()) as { authenticated: boolean }).authenticated).toBe(true);
  });

  test("a code cannot be redeemed twice", async () => {
    const { verifier, challenge } = pkce();
    const code = await obtainCode(challenge);
    const fields = {
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: verifier,
      client_id: CLIENT_ID,
      client_secret: API_KEY,
    };
    expect((await token(fields)).status).toBe(200);
    const again = await token(fields);
    expect(again.status).toBe(400);
    expect(((await again.json()) as { error: string }).error).toBe("invalid_grant");
  });

  test("a wrong PKCE verifier is refused", async () => {
    const { challenge } = pkce();
    const code = await obtainCode(challenge);
    const res = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: pkce().verifier,
      client_id: CLIENT_ID,
      client_secret: API_KEY,
    });
    expect(res.status).toBe(400);
  });

  test("a wrong client secret is refused", async () => {
    const { verifier, challenge } = pkce();
    const code = await obtainCode(challenge);
    const res = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: verifier,
      client_id: CLIENT_ID,
      client_secret: `${API_KEY}-wrong`,
    });
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: string }).error).toBe("invalid_client");
  });

  test("an unrecognised redirect_uri is refused without a redirect", async () => {
    const res = await authorize(pkce().challenge, "https://attacker.example/callback");
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });
});
