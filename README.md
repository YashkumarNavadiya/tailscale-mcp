# tailscale-mcp

[![PyPI](https://img.shields.io/pypi/v/tailscale-mcp.svg)](https://pypi.org/project/tailscale-mcp/) [![CI](https://github.com/YashkumarNavadiya/tailscale-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/tailscale-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency MCP server for Tailscale tailnet devices, DNS, and ACLs.

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "tailscale": {
      "command": "uvx",
      "args": [
        "tailscale-mcp"
      ],
      "env": {
        "TAILSCALE_API_KEY": "your-tailscale-api-key",
        "TAILSCALE_URL": "your-tailscale-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install tailscale-mcp
tailscale-mcp           # stdio (default)
tailscale-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (11)

| Tool | Description | Parameters |
|---|---|---|
| `tailscale_devices` | List devices in a Tailscale tailnet | `tailnet` |
| `tailscale_dns` | Get Tailscale MagicDNS / nameservers config | `tailnet` |
| `tailscale_acl` | Fetch Tailscale tailnet ACL policy | `tailnet` |
| `tailscale_oauth` | Manage optional OAuth 2.1 + PKCE SSO (status, login, logout) | `action`* |
| `tailscale_routes` | Get or update subnet routes for a Tailscale device | `device_id`*, `routes` |
| `tailscale_keys` | List or create Tailscale auth keys | `tailnet` |
| `tailscale_audit_logs` | Query Tailscale tailnet configuration audit logs | `tailnet` |
| `tailscale_device_ops` | Manage Tailscale devices: get, authorize, set_tags, delete (requires confirm=true) | `action`*, `device_id`*, `tags`, `confirm` |
| `tailscale_dns_ops` | Manage Tailscale search paths and split DNS config | `action`*, `tailnet`, `search_paths` |
| `tailscale_acl_ops` | Validate or preview Tailscale tailnet ACL policy | `action`*, `tailnet`, `acl`* |
| `tailscale_webhooks` | List, create, or delete Tailscale tailnet webhooks | `action`*, `tailnet`, `webhook_id`, `payload` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `TAILSCALE_URL` | No | No | Base API URL (default https://api.tailscale.com/api/v2) |
| `TAILSCALE_API_KEY` | No | Yes | Default API token/key for tailscale-mcp |
| `TAILSCALE_VERIFY_SSL` | No | No | Verify TLS certificates (default true) |
| `TAILSCALE_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for optional SSO login |
| `TAILSCALE_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `TAILSCALE_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `TAILSCALE_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export TAILSCALE_OAUTH_CLIENT_ID="your-public-client-id"
export TAILSCALE_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export TAILSCALE_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export TAILSCALE_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `tailscale_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `TAILSCALE_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/tailscale-mcp -->
