"""T012: committed vector manifest integrity checks."""

from __future__ import annotations

import hashlib
import json

from tests.support import VECTOR_DIR, iter_vectors, load_vector


def test_manifest_lists_every_vector_file() -> None:
    manifest = load_vector("manifest.json")
    listed = {entry["file"] for entry in manifest["vectors"]}
    on_disk = {
        path.name
        for path in VECTOR_DIR.glob("*.json")
        if path.name not in {"manifest.json", "statistics.json"}
    }
    assert listed == on_disk


def test_manifest_digests_match_file_bytes() -> None:
    manifest = load_vector("manifest.json")
    for entry in manifest["vectors"]:
        data = (VECTOR_DIR / entry["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["file"]


def test_manifest_vector_ids_are_unique_and_approved() -> None:
    manifest = load_vector("manifest.json")
    ids = [entry["vector_id"] for entry in manifest["vectors"]]
    assert len(ids) == len(set(ids))
    assert all(entry["status"] == "approved" for entry in manifest["vectors"])


def test_every_vector_declares_versions_and_provenance() -> None:
    for vector in iter_vectors(""):
        assert vector["vector_format_version"] == 1
        assert vector["algorithm_version"] == 1
        assert vector["keyfile_format_version"] == 1
        assert vector["canonicalization_version"] == "idnorm-v1"
        assert vector["policy_encoding_version"] == "policy-encode-v1"
        assert vector["status"] == "approved"
        assert vector["provenance"]
        assert set(vector["inputs"]).isdisjoint({"passphrase_hash", "password_hash"})


def test_manifest_is_canonical_json() -> None:
    raw = (VECTOR_DIR / "manifest.json").read_text(encoding="utf-8")
    assert raw.endswith("\n")
    assert json.loads(raw)["manifest_version"] == 1
