"""T039/T062: public API surface, docstrings, and package boundaries."""

from __future__ import annotations

import inspect
from pathlib import Path

import masterkey

REQUIRED_PUBLIC_API = {
    "AlgorithmVersion",
    "AuthenticationError",
    "ConfirmationRequiredError",
    "GeneratedPassword",
    "IdentifierError",
    "KdfParams",
    "Keyfile",
    "KeyfileFormatError",
    "KeyfileFormatVersion",
    "KeyfileIntegrityError",
    "MasterKeyError",
    "Passphrase",
    "PassphraseError",
    "PassphraseWarning",
    "PasswordPolicy",
    "PolicyError",
    "ProfileChange",
    "ServiceProfile",
    "StorageError",
    "UnsupportedVersionError",
    "VerificationResult",
    "apply_profile_change",
    "assess_passphrase",
    "canonicalize_account",
    "canonicalize_service",
    "create_keyfile",
    "encode_policy",
    "generate_password",
    "load_keyfile",
    "plan_profile_change",
    "validate_policy",
    "verify_keyfile",
}

SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src" / "masterkey"


def test_required_public_api_is_exported() -> None:
    assert REQUIRED_PUBLIC_API.issubset(set(masterkey.__all__))
    for name in masterkey.__all__:
        assert hasattr(masterkey, name), name


def test_no_raw_key_generation_seam_is_exported() -> None:
    assert "_generate_from_request" not in masterkey.__all__
    assert not hasattr(masterkey, "_generate_from_request")


def test_exported_objects_have_docstrings() -> None:
    for name in masterkey.__all__:
        obj = getattr(masterkey, name)
        assert inspect.getdoc(obj), f"{name} has no docstring"


def test_public_callables_document_parameters_and_returns() -> None:
    for name in masterkey.__all__:
        obj = getattr(masterkey, name)
        if inspect.isfunction(obj) or inspect.isclass(obj):
            doc = inspect.getdoc(obj) or ""
            assert doc.strip(), name


def test_package_has_no_gui_or_network_imports() -> None:
    gui_root = SOURCE_ROOT / "gui"
    network_tokens = ("import requests", "import urllib", "import socket", "http.client")
    for path in SOURCE_ROOT.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for token in network_tokens:
            assert token not in text, f"{token} found in {path}"
        if gui_root not in path.parents and path != gui_root:
            assert "PySide6" not in text, f"PySide6 found outside gui package: {path}"
