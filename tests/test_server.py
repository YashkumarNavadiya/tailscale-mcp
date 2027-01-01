import json, os
from pathlib import Path
from unittest.mock import patch
from tailscale_mcp.oauth_pkce import TokenStore, generate_pkce_pair
from tailscale_mcp.server import TOOLS, handle_rpc_request


def test_initialize_ping_and_oauth(tmp_path: Path):
    assert handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"] == {}
    tl = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(tl["result"]["tools"]) == len(TOOLS)
    v, c = generate_pkce_pair()
    assert 43 <= len(v) <= 128 and "=" not in c
    tf = tmp_path / "oauth.json"
    TokenStore(tf).save({"access_token": "tok", "expires_in": 3600})
    with patch.dict(os.environ, {"TAILSCALE_OAUTH_TOKEN_FILE": str(tf)}, clear=False):
        r = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "tailscale_oauth", "arguments": {"action": "status"}}})
    assert json.loads(r["result"]["content"][0]["text"])["has_cached_token"] is True
