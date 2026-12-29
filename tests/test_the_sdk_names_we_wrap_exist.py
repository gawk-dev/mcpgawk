"""mcpgawk wraps private names of the MCP SDK's sign-in client. A missing one must fail HERE, by name.

SDK 2.4 moved a decision in front of a method we wrap, and every stored sign-in stopped refreshing in
an SDK our range allowed. The range now stops at the last minor version tested.
"""
from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

from mcp.client.auth import OAuthClientProvider, oauth2
from mcp.client.auth.oauth2 import OAuthContext

from mcpgawk import oauth_login

ROOT = Path(__file__).resolve().parents[1]


def test_every_sdk_name_we_wrap_is_there():
    fields = set(OAuthContext.__dataclass_fields__)
    missing = ([f"OAuthClientProvider.{n}" for n in oauth_login.SDK_PROVIDER_NAMES
                if not callable(getattr(OAuthClientProvider, n, None))]
               + [f"OAuthContext.{n}" for n in oauth_login.SDK_CONTEXT_NAMES
                  if n not in fields and not hasattr(OAuthContext, n)]
               + [f"mcp.client.auth.oauth2.{n}" for n in oauth_login.SDK_MODULE_NAMES
                  if n not in vars(oauth2)])
    assert not missing, f"this MCP SDK no longer has {missing}: mcpgawk's sign-in wraps do nothing"


def test_the_sdk_still_decides_under_the_lock_we_wrap():
    flow = inspect.getsource(OAuthClientProvider._auth_flow)
    order = [flow.find(s) for s in ("async with self.context.lock", "self._initialize()",
                                    "self.context.is_token_valid()", "self._refresh_token()")]
    assert -1 not in order and order == sorted(order), (
        f"the SDK's sign-in flow changed shape ({order}); read it before widening the range")
    assert "self._initialized" in inspect.getsource(OAuthClientProvider.__init__)


def test_no_private_sdk_name_is_used_without_being_listed():
    known = {*oauth_login.SDK_PROVIDER_NAMES, *oauth_login.SDK_MODULE_NAMES, "_initialized",
             "_mcpgawk_refresh_lock", "_mcpgawk_loaded"}
    used = set()
    for rel in ("src/mcpgawk/oauth_login.py", "src/gawk_platform/enforce/remote_auth.py"):
        path = ROOT / rel
        if not path.is_file():
            continue                                   # the public copy ships without the platform
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                    and node.value.id in ("provider", "_sdk_oauth2") and node.attr.startswith("_"):
                used.add(node.attr)
    assert used and used <= known, f"private SDK names not in the lists: {sorted(used - known)}"


def test_the_range_stops_at_the_last_minor_version_tested():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^\s*"mcp>=2\.2,<2\.5"', text, re.M), (
        "a new minor MCP SDK must pass the sign-in tests before customers get it")
