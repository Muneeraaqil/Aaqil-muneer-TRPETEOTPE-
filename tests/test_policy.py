from __future__ import annotations

from pathlib import Path

import pytest

from sandboxkit.errors import PolicyDenied, PolicyError
from sandboxkit.policy import load_policy, path_matches_glob, policy_from_dict


def test_load_bundled_default_policy() -> None:
    policy = load_policy()
    assert policy.name == "default"
    assert policy.network.enabled is False
    assert "echo" in policy.commands.allow


def test_deny_list_beats_allow_list() -> None:
    policy = policy_from_dict(
        {"commands": {"allow": ["echo", "rm"], "deny": ["rm"]}}
    )
    policy.check_command(["echo", "hi"])
    with pytest.raises(PolicyDenied, match="denied"):
        policy.check_command(["rm", "-rf", "."])


def test_unknown_command_is_denied(policy) -> None:
    with pytest.raises(PolicyDenied, match="allow list"):
        policy.check_command(["uname"])


def test_empty_allow_list_denies_all() -> None:
    policy = policy_from_dict({"commands": {"allow": [], "deny": []}})
    with pytest.raises(PolicyDenied, match="no commands"):
        policy.check_command(["echo"])


def test_network_disabled_blocks_http(policy) -> None:
    with pytest.raises(PolicyDenied, match="network is disabled"):
        policy.check_http_url("https://example.com")


def test_network_allow_list() -> None:
    policy = policy_from_dict(
        {
            "network": {
                "enabled": True,
                "allowed_domains": ["example.com"],
                "allowed_schemes": ["https"],
            }
        }
    )
    policy.check_http_url("https://example.com/path")
    policy.check_http_url("https://docs.example.com/path")
    with pytest.raises(PolicyDenied, match="domain not allowed"):
        policy.check_http_url("https://evil.example.net")
    with pytest.raises(PolicyDenied, match="scheme"):
        policy.check_http_url("http://example.com")


def test_invalid_policy_file(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("- just a list\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="mapping"):
        load_policy(path)


def test_missing_policy_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "missing.yaml")


def test_denied_globs_match_nested_secrets() -> None:
    assert path_matches_glob(".ssh/id_rsa", "**/.ssh/**")
    assert path_matches_glob("nested/.ssh/id_rsa", "**/.ssh/**")
    assert path_matches_glob(".env", "**/.env")
    assert path_matches_glob("app/.env", "**/.env")
    assert not path_matches_glob("hello.txt", "**/.ssh/**")
