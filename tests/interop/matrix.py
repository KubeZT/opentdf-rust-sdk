from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
JAVA_MANIFEST = "0.manifest.json"
SPEC_MANIFEST = "manifest.json"
PAYLOAD = "0.payload"


def command(peer: str, python_root: Path, work: Path) -> list[str]:
    if peer == "rust":
        return [
            "cargo",
            "run",
            "--quiet",
            "--locked",
            "--manifest-path",
            str(ROOT / "Cargo.toml"),
            "--example",
            "tdf_driver",
            "--",
        ]
    if peer == "python":
        return [sys.executable, str(python_root / "tests/interop/tdf_driver.py")]
    if peer == "go":
        return [str(work / "go-driver")]
    return [
        "mvn",
        "-q",
        "-f",
        str(ROOT / "tests/interop/java/pom.xml"),
        "compile",
        "exec:java",
    ]


def invoke(
    peer: str,
    driver: list[str],
    operation: str,
    source: Path,
    output: Path,
    *,
    expected_error: str | None = None,
    **environment: str,
) -> None:
    args = [operation, str(source), str(output)]
    if peer == "java":
        args = [f"-Dexec.args={operation} '{source}' '{output}'"]
    result = subprocess.run(
        driver + args,
        env=os.environ | environment,
        check=False,
        capture_output=expected_error is not None,
        text=True,
    )
    if expected_error is None:
        result.check_returncode()
        return
    if result.returncode == 0 or output.exists() or expected_error not in result.stderr:
        raise RuntimeError(f"{peer} did not reject {source.name} as expected")


def read_archive(path: Path, manifest_name: str) -> tuple[dict[str, Any], bytes]:
    with ZipFile(path) as archive:
        if sorted(archive.namelist()) != sorted((manifest_name, PAYLOAD)):
            raise ValueError(f"unexpected members in {path.name}")
        return json.loads(archive.read(manifest_name)), archive.read(PAYLOAD)


def write_archive(
    path: Path,
    manifest: dict[str, Any],
    payload: bytes,
    *,
    payload_name: str = PAYLOAD,
    ambiguous: bool = False,
) -> Path:
    encoded = json.dumps(manifest, separators=(",", ":"))
    with ZipFile(path, "w") as archive:
        archive.writestr(payload_name, payload)
        archive.writestr(SPEC_MANIFEST, encoded)
        if ambiguous:
            archive.writestr(JAVA_MANIFEST, encoded)
    return path


def rejection_cases(
    work: Path,
    archives: dict[str, Path],
    commands: dict[str, list[str]],
    original: bytes,
) -> None:
    denied_token = os.environ["OTDF_DENIED_ACCESS_TOKEN"]
    shared_token = os.environ["OTDF_SHARED_ACCESS_TOKEN"]
    legacy, spec = archives["rust-legacy"], archives["rust-spec"]
    manifest, payload = read_archive(spec, SPEC_MANIFEST)
    ambiguous = write_archive(work / "ambiguous.tdf", manifest, payload, ambiguous=True)
    tampered = write_archive(
        work / "tampered.tdf",
        manifest,
        payload[:12] + bytes([payload[12] ^ 1]) + payload[13:],
    )
    key_access = manifest["encryptionInformation"]["keyAccess"]
    key_access.append(key_access[0].copy())
    multiple_grants = write_archive(work / "multiple-grants.tdf", manifest, payload)
    key_access.pop()

    manifest["payload"]["url"] = "test-payload.bin"
    renamed = write_archive(
        work / "referenced.tdf", manifest, payload, payload_name="test-payload.bin"
    )
    manifest["payload"]["url"] = PAYLOAD

    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        unavailable_kas = f"http://127.0.0.1:{reserved.getsockname()[1]}"
        key_access[0]["url"] = unavailable_kas
        unavailable = write_archive(work / "unavailable.tdf", manifest, payload)

        for peer, errors in (
            (
                "rust",
                ("Invalid", "Authentication", "PermissionDenied", "transport error"),
            ),
            (
                "python",
                ("TDF error:", "HTTP 401", "KAS denied access", "could not be reached"),
            ),
        ):
            driver = commands[peer]
            output = work / f"{peer}-referenced.bin"
            invoke(peer, driver, "open", renamed, output)
            if output.read_bytes() != original:
                raise ValueError(f"{peer} resolved the wrong payload")
            for path in (ambiguous, tampered, multiple_grants):
                invoke(
                    peer,
                    driver,
                    "open",
                    path,
                    work / "rejected.bin",
                    expected_error=errors[0],
                )
            for path in (legacy, spec):
                shared_output = work / f"{peer}-{path.stem}-shared.bin"
                invoke(
                    peer,
                    driver,
                    "open",
                    path,
                    shared_output,
                    OTDF_ACCESS_TOKEN=shared_token,
                )
                if shared_output.read_bytes() != original:
                    raise ValueError(f"{peer} shared-KAS read returned different bytes")
                invoke(
                    peer,
                    driver,
                    "open",
                    path,
                    work / "invalid-token.bin",
                    expected_error=errors[1],
                    OTDF_ACCESS_TOKEN="invalid",
                )
                invoke(
                    peer,
                    driver,
                    "open",
                    path,
                    work / "denied.bin",
                    expected_error=errors[2],
                    OTDF_ACCESS_TOKEN=denied_token,
                )
            invoke(
                peer,
                driver,
                "open",
                unavailable,
                work / "unavailable.bin",
                expected_error=errors[3],
                OTDF_KAS_URL=unavailable_kas,
            )
            print(
                f"{peer} shared-KAS, payload-reference, and rejection checks passed",
                flush=True,
            )


def main() -> None:
    python_root = Path(
        sys.argv[1] if len(sys.argv) > 1 else ROOT.parent / "opentdf-python-sdk"
    ).resolve()
    for name in (
        "OTDF_ACCESS_TOKEN",
        "OTDF_SHARED_ACCESS_TOKEN",
        "OTDF_DENIED_ACCESS_TOKEN",
    ):
        if not os.environ.get(name):
            raise SystemExit(f"Set {name} before running the live matrix")
    with TemporaryDirectory(prefix="opentdf-matrix-") as temporary:
        work = Path(temporary)
        source = work / "input.bin"
        original = bytes(range(256)) * 8193
        source.write_bytes(original)
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", str(work / "go-driver"), "."],
            cwd=ROOT / "tests/interop/go",
            env=os.environ | {"CGO_ENABLED": "0"},
            check=True,
        )
        commands = {
            peer: command(peer, python_root, work)
            for peer in ("rust", "python", "go", "java")
        }
        archives = {}
        for peer in commands:
            for profile in (
                ("legacy", "spec") if peer in ("rust", "python") else ("legacy",)
            ):
                artifact = work / f"{peer}-{profile}.tdf"
                invoke(
                    peer,
                    commands[peer],
                    "create-spec" if profile == "spec" else "create",
                    source,
                    artifact,
                )
                archives[f"{peer}-{profile}"] = artifact
                manifest, _ = read_archive(
                    artifact, SPEC_MANIFEST if profile == "spec" else JAVA_MANIFEST
                )
                if profile == "spec":
                    binding = manifest["encryptionInformation"]["keyAccess"][0][
                        "policyBinding"
                    ]
                    if (
                        manifest["payload"].get("tdf_spec_version") != "4.3.0"
                        or "schemaVersion" in manifest
                        or len(base64.b64decode(binding["hash"], validate=True)) != 32
                    ):
                        raise ValueError(f"unexpected spec manifest in {artifact.name}")

        for reader, driver in commands.items():
            for writer, artifact in archives.items():
                if reader == "java" and writer.endswith("-spec"):
                    continue
                output = work / f"{writer}-to-{reader}.bin"
                invoke(reader, driver, "open", artifact, output)
                if output.read_bytes() != original:
                    raise ValueError(f"{writer} to {reader} recovered different bytes")
                print(f"{writer} → {reader} passed", flush=True)
            if reader == "go":
                rejection_cases(work, archives, commands, original)


if __name__ == "__main__":
    main()
