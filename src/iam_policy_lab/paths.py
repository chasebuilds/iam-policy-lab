"""Path display that never leaks absolute local paths into reports."""

from __future__ import annotations

from pathlib import Path


def display_path(path: str | Path, base: Path | None = None) -> str:
    """Relative POSIX path when under ``base`` (default: cwd), otherwise just the file name."""
    p = Path(path)
    base = Path.cwd() if base is None else base
    try:
        return p.resolve().relative_to(base.resolve()).as_posix()
    except (ValueError, OSError):
        return p.name


def resolve_ref(ref: str, base_dir: Path) -> Path:
    """Resolve a file reference from a scenario/account file, relative to that file's folder."""
    p = Path(ref)
    return p if p.is_absolute() else (base_dir / p)
