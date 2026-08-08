import os

import pytest

from offsec_mcp import scope


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("OFFSEC_SCOPE", "OFFSEC_SCOPE_FILE", "OFFSEC_ALLOW_ANY"):
        monkeypatch.delenv(var, raising=False)
    scope.reload_scope()
    yield
    scope.reload_scope()


def test_no_scope_blocks_active(monkeypatch):
    scope.reload_scope()
    with pytest.raises(scope.ScopeError):
        scope.require_scope("example.com")


def test_exact_and_subdomain_match(monkeypatch):
    monkeypatch.setenv("OFFSEC_SCOPE", "example.com")
    scope.reload_scope()
    assert scope.in_scope("example.com")
    assert scope.in_scope("api.example.com")
    assert not scope.in_scope("evil.com")


def test_wildcard_match(monkeypatch):
    monkeypatch.setenv("OFFSEC_SCOPE", "*.staging.example.com")
    scope.reload_scope()
    assert scope.in_scope("app.staging.example.com")
    assert not scope.in_scope("staging.example.com")


def test_cidr_match(monkeypatch):
    monkeypatch.setenv("OFFSEC_SCOPE", "10.0.0.0/24")
    scope.reload_scope()
    assert scope.in_scope("10.0.0.15")
    assert not scope.in_scope("10.0.1.15")


def test_url_and_port_normalized(monkeypatch):
    monkeypatch.setenv("OFFSEC_SCOPE", "example.com")
    scope.reload_scope()
    assert scope.in_scope("https://example.com:8443/admin")
    scope.require_scope("https://api.example.com/x")  # must not raise


def test_allow_any_bypass(monkeypatch):
    monkeypatch.setenv("OFFSEC_ALLOW_ANY", "1")
    scope.reload_scope()
    scope.require_scope("anything.example.org")  # must not raise
