"""Desktop GUI package for MasterKey (local-only, no network/telemetry).

This package orchestrates existing MasterKey cores (Feature 001/002). It does not
reimplement cryptography and must not persist secrets.
"""

from __future__ import annotations

__all__ = ["main"]


def main() -> int:
    """Launch the desktop application."""
    from masterkey.gui.app import main as _main

    return _main()
