from __future__ import annotations

from pathlib import Path

import pytest

from sandboxkit.errors import PolicyDenied
from sandboxkit.paths import resolve_in_workspace


def test_relative_path_stays_in_workspace(workspace: Path) -> None:
    resolved = resolve_in_workspace(workspace, "notes/hello.txt")
    assert resolved == (workspace / "notes/hello.txt").resolve()


def test_parent_escape_is_rejected(workspace: Path) -> None:
    with pytest.raises(PolicyDenied, match="escapes"):
        resolve_in_workspace(workspace, "../secret.txt")


def test_absolute_path_outside_workspace_is_rejected(workspace: Path) -> None:
    with pytest.raises(PolicyDenied, match="escapes"):
        resolve_in_workspace(workspace, "/etc/passwd")


def test_symlink_escape_is_rejected(workspace: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = workspace / "link.txt"
    link.symlink_to(outside)
    with pytest.raises(PolicyDenied, match="escapes"):
        resolve_in_workspace(workspace, "link.txt")


def test_nul_byte_is_rejected(workspace: Path) -> None:
    with pytest.raises(PolicyDenied, match="NUL"):
        resolve_in_workspace(workspace, "ok\x00.txt")
