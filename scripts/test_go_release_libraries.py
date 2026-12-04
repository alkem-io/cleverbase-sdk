"""Exercise the transition from native release archives to Git-tracked Go inputs."""

from __future__ import annotations

import hashlib
import tarfile
from typing import TYPE_CHECKING

import pytest

from go_release_libraries import LIBRARY, stage, verify
from sdk_artifact_manifest import NATIVE_PLATFORMS

if TYPE_CHECKING:
    from pathlib import Path


def test_staged_libraries_verify_all_release_targets(tmp_path: Path) -> None:
    archives = tmp_path / "archives"
    archives.mkdir()
    source = tmp_path / "library"
    destination = tmp_path / "bundled"
    commit = "1" * 40
    for platform in NATIVE_PLATFORMS:
        source.write_text(platform)
        archive = archives / f"cleverbase-ffi-v0.0.1-{platform}.tar.gz"
        with tarfile.open(archive, "w:gz") as package:
            package.add(source, arcname=f"lib/{LIBRARY}")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n")

    stage(archives, destination, "0.0.1", commit)
    assert verify(destination) == commit
    for platform in NATIVE_PLATFORMS:
        assert (destination / platform / LIBRARY).read_text() == platform

    (destination / "linux-musl-arm64" / LIBRARY).write_text("altered")
    with pytest.raises(ValueError, match="bundled Go library checksum mismatch: linux-musl-arm64"):
        verify(destination)
