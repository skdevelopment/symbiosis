#!/usr/bin/env python3
"""Generate SHA256SUMS.txt and Ed25519-signed manifest.json for Symbiosis releases.

The canonical signing bytes match `symbiosis_policy::updater::ReleaseManifest::canonical_signing_bytes`
byte-for-byte so `SignedUpdateVerifier` can verify every artifact offline before extraction.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import sys
from typing import Any

RELEASE_MANIFEST_DOMAIN_V1 = "symbiosis-release-manifest-v1"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def infer_platform(filename: str) -> str:
    lower = filename.lower()
    for candidate in (
        "linux-x86_64",
        "linux-aarch64",
        "macos-arm64",
        "macos-x86_64",
        "windows-x86_64",
    ):
        if candidate in lower:
            return candidate
    if lower.endswith((".appimage", ".deb", ".rpm")):
        return "linux-aarch64" if ("aarch64" in lower or "arm64" in lower) else "linux-x86_64"
    if lower.endswith(".dmg"):
        return "macos-arm64" if ("aarch64" in lower or "arm64" in lower) else "macos-x86_64"
    if lower.endswith((".msi", ".exe", ".zip")):
        return "windows-x86_64"
    return "unknown"


def canonical_signing_bytes(manifest: dict[str, Any]) -> bytes:
    canonical = (
        f"{RELEASE_MANIFEST_DOMAIN_V1}\n"
        f"version={manifest['version']}\n"
        f"channel={manifest['channel']}\n"
        f"platform={manifest['platform']}\n"
        f"artifact_name={manifest['artifact_name']}\n"
        f"sha256_hex={manifest['sha256_hex'].lower()}\n"
        f"size_bytes={manifest['size_bytes']}\n"
        f"key_id={manifest['key_id']}\n"
        f"published_at={manifest['published_at']}\n"
    )
    return canonical.encode("utf-8")


def sign_ed25519(private_key_hex: str, message: bytes) -> tuple[str, str]:
    raw_seed = bytes.fromhex(private_key_hex.strip())
    if len(raw_seed) != 32:
        raise ValueError("SYMBIOSIS_RELEASE_SIGNING_KEY must be a 32-byte (64 hex char) Ed25519 seed")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 signing requires the 'cryptography' Python package "
            "(install `python3-cryptography` via apt or inside a virtualenv)"
        ) from exc

    key = Ed25519PrivateKey.from_private_bytes(raw_seed)
    sig_hex = key.sign(message).hex()
    pub_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return sig_hex, pub_hex


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate SHA256SUMS.txt and signed manifest.json")
    parser.add_argument("--dir", required=True, type=pathlib.Path, help="Directory with release artifacts")
    parser.add_argument("--version", required=True, help="SemVer release version (e.g. 0.1.0)")
    parser.add_argument("--channel", default="stable", help="Release channel (stable/beta)")
    parser.add_argument("--key-id", default="symbiosis-release-2026", help="Pinned Ed25519 key identifier")
    parser.add_argument("--sums-out", required=True, type=pathlib.Path, help="Output path for SHA256SUMS.txt")
    parser.add_argument("--manifest-out", required=True, type=pathlib.Path, help="Output path for manifest.json")
    parser.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail closed if SYMBIOSIS_RELEASE_SIGNING_KEY is unset",
    )
    parser.add_argument(
        "--published-at",
        default=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        help="UTC RFC 3339 publication timestamp",
    )
    args = parser.parse_args()

    asset_dir: pathlib.Path = args.dir
    if not asset_dir.is_dir():
        print(f"error: asset directory does not exist: {asset_dir}", file=sys.stderr)
        return 1

    signing_key_hex = os.environ.get("SYMBIOSIS_RELEASE_SIGNING_KEY", "").strip()
    if args.require_signed and not signing_key_hex:
        print(
            "error: SYMBIOSIS_RELEASE_SIGNING_KEY is required for signed releases (--require-signed)",
            file=sys.stderr,
        )
        return 1

    skip_names = {args.sums_out.name, args.manifest_out.name}

    files = sorted(
        p for p in asset_dir.iterdir() if p.is_file() and p.name not in skip_names
    )
    if not files:
        print(f"error: no release artifacts found in {asset_dir}", file=sys.stderr)
        return 1

    sum_lines: list[str] = []
    entries: list[dict[str, Any]] = []
    public_key_hex: str | None = None

    for artifact in files:
        digest = sha256_file(artifact)
        size_bytes = artifact.stat().st_size
        sum_lines.append(f"{digest}  {artifact.name}")

        manifest = {
            "version": args.version,
            "channel": args.channel,
            "platform": infer_platform(artifact.name),
            "artifact_name": artifact.name,
            "sha256_hex": digest,
            "size_bytes": size_bytes,
            "key_id": args.key_id,
            "published_at": args.published_at,
        }

        if signing_key_hex:
            sig_hex, pub_hex = sign_ed25519(signing_key_hex, canonical_signing_bytes(manifest))
            public_key_hex = pub_hex
            entries.append({"manifest": manifest, "signature_hex": sig_hex})
        else:
            entries.append({"manifest": manifest, "signature_hex": None})

    args.sums_out.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    envelope: dict[str, Any] = {
        "schema": RELEASE_MANIFEST_DOMAIN_V1,
        "version": args.version,
        "channel": args.channel,
        "published_at": args.published_at,
        "signed": bool(signing_key_hex),
        "key_id": args.key_id,
        "public_key_hex": public_key_hex,
        "artifacts": entries,
    }
    args.manifest_out.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote {args.sums_out} and {args.manifest_out} "
        f"({len(entries)} artifacts, signed={envelope['signed']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
