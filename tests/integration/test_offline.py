"""T041: the core performs no outbound network activity."""

from __future__ import annotations

import http.client
import socket
import tempfile
import urllib.request
from pathlib import Path
from unittest.mock import patch

from masterkey.generation.context import GenerationRequest
from masterkey.generation.generator import _generate_from_request
from masterkey.keyfile.format import parse_keyfile
from masterkey.keyfile.service import load_keyfile, verify_integrity
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy
from tests.support import load_vector


def _forbid(*args: object, **kwargs: object) -> None:
    raise AssertionError("outbound network access attempted")


def test_core_operations_make_no_network_calls() -> None:
    raw = bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])
    request = GenerationRequest(
        k_gen=b"k" * 32,
        algorithm_version=1,
        service_canonical=b"offline service",
        account_canonical=b"offline account",
        policy_canonical=encode_policy(PasswordPolicy.default()),
    )
    with (
        patch.object(socket, "socket", side_effect=_forbid),
        patch.object(socket, "create_connection", side_effect=_forbid),
        patch.object(urllib.request, "urlopen", side_effect=_forbid),
        patch.object(http.client.HTTPConnection, "connect", side_effect=_forbid),
    ):
        keyfile = parse_keyfile(raw)
        verify_integrity(keyfile)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.keyfile"
            path.write_bytes(raw)
            assert load_keyfile(path) == keyfile
        password = _generate_from_request(request)
        assert len(password.value) == 16


def test_importing_the_package_does_not_open_connections() -> None:
    with patch.object(socket, "create_connection", side_effect=_forbid):
        import masterkey  # noqa: F401

        assert masterkey.__all__
