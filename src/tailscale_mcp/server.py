"""Token-efficient, zero-dependency MCP server for tailscale-mcp."""
from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from tailscale_mcp.http_transport import serve_http
from tailscale_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

logger = logging.getLogger("tailscale_mcp")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "tailscale_devices",
        "description": "List devices in a Tailscale tailnet",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tailnet": {
                    "type": "string",
                    "default": "-",
                    "description": "Tailnet name or - for default"
                }
            }
        }
    },
    {
        "name": "tailscale_dns",
        "description": "Get Tailscale MagicDNS / nameservers config",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tailnet": {
                    "type": "string",
                    "default": "-"
                }
            }
        }
    },
    {
        "name": "tailscale_acl",
        "description": "Fetch Tailscale tailnet ACL policy",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tailnet": {
                    "type": "string",
                    "default": "-"
                }
            }
        }
    },
    {
        "name": "tailscale_oauth",
        "description": "Manage optional OAuth 2.1 + PKCE SSO (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "login",
                        "logout"
                    ]
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "tailscale_routes",
        "description": "Get or update subnet routes for a Tailscale device",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "string"
                },
                "routes": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                }
            },
            "required": [
                "device_id"
            ]
        }
    },
    {
        "name": "tailscale_keys",
        "description": "List or create Tailscale auth keys",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tailnet": {
                    "type": "string",
                    "default": "-"
                }
            }
        }
    },
    {
        "name": "tailscale_audit_logs",
        "description": "Query Tailscale tailnet configuration audit logs",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tailnet": {
                    "type": "string",
                    "default": "-"
                }
            }
        }
    },
    {
        "name": "tailscale_device_ops",
        "description": "Manage Tailscale devices: get, authorize, set_tags, delete (requires confirm=true)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "get",
                        "authorize",
                        "set_tags",
                        "delete"
                    ]
                },
                "device_id": {
                    "type": "string"
                },
                "tags": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                },
                "confirm": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "action",
                "device_id"
            ]
        }
    },
    {
        "name": "tailscale_dns_ops",
        "description": "Manage Tailscale search paths and split DNS config",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "get_searchpaths",
                        "set_searchpaths",
                        "get_split_dns"
                    ]
                },
                "tailnet": {
                    "type": "string",
                    "default": "-"
                },
                "search_paths": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "tailscale_acl_ops",
        "description": "Validate or preview Tailscale tailnet ACL policy",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "validate",
                        "preview"
                    ]
                },
                "tailnet": {
                    "type": "string",
                    "default": "-"
                },
                "acl": {
                    "type": "object"
                }
            },
            "required": [
                "action",
                "acl"
            ]
        }
    },
    {
        "name": "tailscale_webhooks",
        "description": "List, create, or delete Tailscale tailnet webhooks",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list",
                        "create",
                        "delete"
                    ]
                },
                "tailnet": {
                    "type": "string",
                    "default": "-"
                },
                "webhook_id": {
                    "type": "string"
                },
                "payload": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    }
]


def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("TAILSCALE_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "tailscale-mcp" / "oauth_token.json"
    return TokenStore(path)


def _get_config() -> tuple[str, dict[str, str], ssl.SSLContext]:
    base_url = os.environ.get("TAILSCALE_URL", "https://api.tailscale.com/api/v2").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("TAILSCALE_URL must start with https:// or http://")
    verify = os.environ.get("TAILSCALE_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    key = os.environ.get("TAILSCALE_API_KEY", "").strip()
    oauth_tok = os.environ.get("TAILSCALE_OAUTH_TOKEN", "").strip()
    if oauth_tok:
        headers["Authorization"] = f"Bearer {oauth_tok}"
    elif key:
        headers["Authorization"] = f"Bearer {key}"
    else:
        store = _oauth_token_store()
        cached = store.load()
        if cached and cached.get("access_token") and not is_token_expired(cached):
            headers["Authorization"] = f"Bearer {cached['access_token']}"
        else:
            raise RuntimeError("Set TAILSCALE_API_KEY or TAILSCALE_OAUTH_TOKEN")
    return base_url, headers, ctx


def _api_request(path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
    base_url, headers, ctx = _get_config()
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)  # nosec B310
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:  # nosec B310
        raw = resp.read().decode("utf-8").strip()
        return json.loads(raw) if raw else {}


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    tn = str(args.get("tailnet") or "-").strip()
    if name == "tailscale_devices":
        return _api_request(f"/tailnet/{tn}/devices")
    if name == "tailscale_dns":
        return _api_request(f"/tailnet/{tn}/dns/nameservers")
    if name == "tailscale_acl":
        return _api_request(f"/tailnet/{tn}/acl")
    if name == "tailscale_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {"has_cached_token": bool(tok and tok.get("access_token")), "expired": is_token_expired(tok) if tok else True}
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            tok = login_with_pkce(auth_url=os.environ["TAILSCALE_OAUTH_AUTH_URL"], token_url=os.environ["TAILSCALE_OAUTH_TOKEN_URL"], client_id=os.environ["TAILSCALE_OAUTH_CLIENT_ID"], store=store)
            return {"logged_in": True, "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "tailscale-mcp", "version": "0.3.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="tailscale-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
