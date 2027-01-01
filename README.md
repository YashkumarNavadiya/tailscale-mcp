# tailscale-mcp

[![tailscale-mcp MCP server](https://mcprush.com/badge/tailscale-mcp/card.svg)](https://mcprush.com/to/tailscale-mcp?ref=badge)

Token-efficient, zero-dependency MCP server for Tailscale tailnet devices, DNS, and ACLs.

## Quickstart

```bash
pip install tailscale-mcp
export TAILSCALE_API_KEY="your-api-token"
tailscale-mcp           # stdio (default)
tailscale-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static token auth (`TAILSCALE_API_KEY`) is the default. For SSO, set `TAILSCALE_OAUTH_CLIENT_ID`, `TAILSCALE_OAUTH_AUTH_URL`, and `TAILSCALE_OAUTH_TOKEN_URL`, then run `tailscale_oauth` with `{"action": "login"}`.

<!-- mcp-name: io.github.YashkumarNavadiya/tailscale-mcp -->
