These routes exist only while **Settings → Local REST API → Advanced settings → Enable OAuth for remote MCP connectors** is on; with it off they answer `401` like any other unknown route without a key.

They make the plugin a minimal OAuth 2.1 authorization server, so that MCP clients which can only authenticate through OAuth -- claude.ai's custom connectors among them -- can reach `/mcp/`. There are no accounts: the client presents this vault's **API key as its OAuth client secret**, and the access token it receives is the API key itself. Changing the API key therefore invalidates every token issued.

The flow is the authorization-code grant with PKCE (`S256` only). `GET /oauth/authorize` approves every well-formed request without a login page and redirects back with a single-use code valid for two minutes; the API key is checked when that code is exchanged at `POST /oauth/token`. Codes are only ever sent to Claude's connector callbacks (`https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback`).

URLs in the discovery documents are built from the request's `X-Forwarded-Proto` and `X-Forwarded-Host` headers when present, otherwise from its protocol and `Host`, so they name the address a client reached the server at through a tunnel.
