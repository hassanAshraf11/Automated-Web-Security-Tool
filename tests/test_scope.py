"""Tests for authorized-lab scope validation."""

from __future__ import annotations

import pytest

from web_sec_checker.scope import ScopeError, ScopePolicy, validate_target_url


def test_loopback_urls_allowed_by_default() -> None:
    policy = ScopePolicy()
    assert validate_target_url("http://127.0.0.1:8080/login", policy) == "http://127.0.0.1:8080/login"
    assert validate_target_url("https://localhost:8443", policy) == "https://localhost:8443/"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://127.0.0.1/pub",
        "http://user:pass@127.0.0.1:8080/",
        "https://8.8.8.8/",
        "http://192.168.10.20/",
    ],
)
def test_unauthorized_or_invalid_urls_rejected_by_default(bad_url: str) -> None:
    with pytest.raises(ScopeError):
        validate_target_url(bad_url, ScopePolicy())


def test_private_ip_allowed_only_with_flag_or_cidr() -> None:
    private_url = "http://10.20.30.40:8000/"
    with pytest.raises(ScopeError):
        validate_target_url(private_url, ScopePolicy(allow_private=False))

    assert (
        validate_target_url(private_url, ScopePolicy(allow_private=True))
        == private_url
    )

    cidr_policy = ScopePolicy.from_entries(["10.20.0.0/16"])
    assert validate_target_url(private_url, cidr_policy) == private_url
