"""Path resolution helpers that work both from source and PyInstaller bundles."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller frozen executable."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def bundle_root() -> Path:
    """Return the root directory for bundled read-only assets (static, models, data)."""
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent


def runtime_root() -> Path:
    """Return a writable root directory for user exports, uploaded captures, and logs."""
    if is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        try:
            test_file = exe_dir / ".write_test"
            test_file.touch()
            test_file.unlink()
            return exe_dir
        except OSError:
            local_app = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "NewtWOHRK-DIHTEKSHN"
            local_app.mkdir(parents=True, exist_ok=True)
            return local_app
    return Path(__file__).resolve().parent.parent


def static_dir() -> Path:
    return bundle_root() / "static"


def models_dir() -> Path:
    return bundle_root() / "models"


def data_dir() -> Path:
    return bundle_root() / "data"


def exports_dir() -> Path:
    path = runtime_root() / "exports"
    path.mkdir(parents=True, exist_ok=True)
    return path
