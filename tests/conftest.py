from __future__ import annotations

from pathlib import Path

import pytest

from sandboxkit.policy import Policy, policy_from_dict


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    path = tmp_path / "workspace"
    path.mkdir()
    return path


@pytest.fixture
def policy() -> Policy:
    return policy_from_dict(
        {
            "name": "test",
            "timeout_seconds": 2,
            "max_output_bytes": 1024,
            "max_steps": 8,
            "network": {"enabled": False, "allowed_domains": [], "allowed_schemes": ["https"]},
            "filesystem": {
                "allow_write": True,
                "denied_globs": ["**/.ssh/**", "**/.env"],
            },
            "commands": {
                "allow": ["echo", "ls", "cat", "pwd", "python3", "sleep"],
                "deny": ["rm", "sudo", "curl"],
            },
            "resources": {"memory_mb": 128, "cpus": 0.5, "pids": 32},
        }
    )
