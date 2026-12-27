"""Workspace path jail. Resolves agent paths and rejects escapes."""

from __future__ import annotations

import os
from pathlib import Path

from sandboxkit.errors import PolicyDenied


def resolve_in_workspace(workspace: Path, user_path: str) -> Path:
    """Return an absolute path inside *workspace* or raise PolicyDenied.

    Relative paths are interpreted against the workspace root. Absolute paths
    are accepted only when they already lie inside the workspace. Symlinks are
    resolved before the containment check so a link cannot point outside.
    """
    if user_path is None or str(user_path).strip() == "":
        raise PolicyDenied("path is empty")
    if "\x00" in user_path:
        raise PolicyDenied("path contains a NUL byte")

    workspace_root = workspace.resolve()
    raw = Path(user_path)
    candidate = raw if raw.is_absolute() else (workspace_root / raw)

    # Resolve existing parents so `workspace/link/../secret` cannot escape.
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise PolicyDenied(f"could not resolve path: {user_path}") from exc

    if not _is_relative_to(resolved, workspace_root):
        raise PolicyDenied(f"path escapes workspace: {user_path}")
    return resolved


def relative_to_workspace(workspace: Path, resolved: Path) -> str:
    rel = resolved.resolve(strict=False).relative_to(workspace.resolve())
    posix = rel.as_posix()
    return "." if posix == "." else posix


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def ensure_workspace(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir():
        raise PolicyDenied(f"workspace is not a directory: {path}")
    # Touch resolve() so later jail checks use a real path.
    resolved = path.resolve()
    if not os.access(resolved, os.R_OK):
        raise PolicyDenied(f"workspace is not readable: {resolved}")
    return resolved
