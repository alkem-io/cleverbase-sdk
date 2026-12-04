"""Stage and verify the native libraries included in the released Go module."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tarfile
from pathlib import Path

from sdk_artifact_manifest import COMMIT, NATIVE_PLATFORMS

LIBRARY = "libcleverbase_ffi.a"
STAGE_ARGUMENT_COUNT = 4


def stage(archives: Path, destination: Path, version: str, commit: str) -> None:
    """Extract the six static archives from the verified release set."""
    if COMMIT.fullmatch(commit) is None:
        msg = "invalid Go library source commit"
        raise ValueError(msg)
    libraries: dict[str, str] = {}
    for platform in NATIVE_PLATFORMS:
        name = f"cleverbase-ffi-v{version}-{platform}.tar.gz"
        expected, filename = (archives / f"{name}.sha256").read_text().split()
        with (archives / name).open("rb") as archive:
            if filename != name or hashlib.file_digest(archive, "sha256").hexdigest() != expected:
                msg = f"native archive checksum mismatch: {name}"
                raise ValueError(msg)
        target = destination / platform / LIBRARY
        target.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archives / name, "r:gz") as package:
            library = package.extractfile(f"lib/{LIBRARY}")
            if library is None:
                msg = f"static library is missing: {name}"
                raise ValueError(msg)
            with library, target.open("wb") as output:
                shutil.copyfileobj(library, output)
        with target.open("rb") as source:
            libraries[platform] = hashlib.file_digest(source, "sha256").hexdigest()
    (destination / "manifest.json").write_text(
        json.dumps({"commit": commit, "libraries": libraries}, indent=2) + "\n",
    )


def verify(directory: Path) -> str:
    """Verify every bundled platform and return the source commit to the caller."""
    manifest = json.loads((directory / "manifest.json").read_text())
    if COMMIT.fullmatch(manifest["commit"]) is None:
        msg = "invalid Go library source commit"
        raise ValueError(msg)
    if set(manifest["libraries"]) != set(NATIVE_PLATFORMS):
        msg = "Go library manifest does not cover all release targets"
        raise ValueError(msg)
    for platform in NATIVE_PLATFORMS:
        with (directory / platform / LIBRARY).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != manifest["libraries"][platform]:
                msg = f"bundled Go library checksum mismatch: {platform}"
                raise ValueError(msg)
    return manifest["commit"]


def main(argv: list[str]) -> int:
    """Stage or verify release libraries from CI."""
    args = argv[2:]
    if argv[1:2] == ["stage"] and len(args) == STAGE_ARGUMENT_COUNT:
        stage(Path(args[0]), Path(args[1]), args[2], args[3])
    elif argv[1:2] == ["verify"] and len(args) == 1:
        sys.stdout.write(verify(Path(args[0])) + "\n")
    else:
        sys.stderr.write(
            "usage: go_release_libraries.py stage <archives> <destination> <version> <commit>"
            " | verify <directory>\n",
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
