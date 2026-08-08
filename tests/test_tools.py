import pytest

from offsec_mcp import scope
from offsec_mcp.tools import network, web


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("OFFSEC_SCOPE", "OFFSEC_SCOPE_FILE", "OFFSEC_ALLOW_ANY"):
        monkeypatch.delenv(var, raising=False)
    scope.reload_scope()
    yield
    scope.reload_scope()


async def test_analyze_js_inline_finds_secrets():
    js = """
        const AWS = "AKIAIOSFODNN7EXAMPLE";
        fetch("/api/v1/users?id=1&token=abc");
        const gh = "ghp_0123456789012345678901234567890123456";
    """
    result = await web.analyze_js(js)
    types = {s["type"] for s in result["secrets"]}
    assert "aws_access_key" in types
    assert "github_token" in types
    assert "/api/v1/users" in result["endpoints"]
    assert "id" in result["parameters"]
    # secrets must be redacted, never returned in full
    assert all("…" in s["match"] or len(s["match"]) <= 12 for s in result["secrets"])


async def test_analyze_js_url_requires_scope():
    with pytest.raises(scope.ScopeError):
        await web.analyze_js("https://not-in-scope.example/main.js")


async def test_port_scan_requires_scope():
    with pytest.raises(scope.ScopeError):
        await network.port_scan("scanme.example.com")


async def test_port_scan_localhost_in_scope(monkeypatch):
    monkeypatch.setenv("OFFSEC_SCOPE", "127.0.0.1/32")
    scope.reload_scope()
    result = await network.port_scan("127.0.0.1", ports=[9])  # discard port, almost surely closed
    assert result["host"] == "127.0.0.1"
    assert result["scanned"] == 1
    assert "open_ports" in result


async def test_http_probe_rejects_out_of_scope():
    with pytest.raises(scope.ScopeError):
        await web.http_probe("https://not-authorized.example")
