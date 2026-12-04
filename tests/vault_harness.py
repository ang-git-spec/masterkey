"""Shared synthetic integration harness for encrypted vault tests.

Every value is synthetic. The harness creates a real keyfile through Feature 001 so the
two-secret flow is exercised end to end. Tests that call it must first call
``require_argon2()`` because keyfile derivation depends on ``argon2-cffi``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import create_keyfile
from masterkey.secrets import Passphrase
from masterkey.vault.storage import VaultPaths


@dataclass(frozen=True)
class VaultHarness:
    """Resolved paths plus a real synthetic keyfile and passphrase."""

    root: Path
    paths: VaultPaths
    keyfile: Keyfile
    passphrase: Passphrase

    @property
    def keyfile_path(self) -> Path:
        """Return the on-disk keyfile path."""
        return self.root / "synthetic.keyfile"


def make_harness(root: Path) -> VaultHarness:
    """Create a real synthetic keyfile under ``root`` and resolve vault paths."""
    paths = VaultPaths.from_environment(
        data_home=root / "data",
        state_home=root / "state",
    )
    passphrase = Passphrase.from_text("synthetic integration passphrase")
    keyfile = create_keyfile(passphrase, root / "synthetic.keyfile")
    return VaultHarness(
        root=root,
        paths=paths,
        keyfile=keyfile,
        passphrase=passphrase,
    )
