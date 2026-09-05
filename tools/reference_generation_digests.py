#!/usr/bin/env python3
"""Independent SHA-256 oracle for frozen generation digest fixtures."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import sys
import uuid


VERSIONS = {
    "startup": ("mb-startup-route-generation-v1", b"mb-startup-route-generation-v1\0"),
    "route-set": ("mb-route-set-publication-v1", b"mb-route-set-publication-v1\0"),
    "release": ("mb-release-route-overlay-v1", b"mb-release-route-overlay-v1\0"),
}


class FixtureError(RuntimeError):
    """A logical input, preimage, or frozen digest violates the specification."""


def framed(value: str) -> bytes:
    """Encode one required UTF-8 field with its unsigned big-endian length."""
    encoded = value.encode("utf-8")
    if len(encoded) > 0xFFFF_FFFF:
        raise FixtureError("digest field exceeds u32 framing")
    return struct.pack(">I", len(encoded)) + encoded


def rendered_bytes(route: dict[str, object]) -> bytes:
    """Decode and authenticate the human-reviewable rendered route bytes."""
    try:
        rendered = base64.b64decode(str(route["rendered_bytes_base64"]), validate=True)
    except (KeyError, ValueError) as error:
        raise FixtureError("invalid rendered_bytes_base64") from error
    actual = "sha256:" + hashlib.sha256(rendered).hexdigest()
    if route.get("rendered_digest") != actual:
        raise FixtureError("rendered bytes differ from rendered_digest")
    return rendered


def build_preimage(fixture: dict[str, object]) -> bytes:
    """Build a preimage solely from logical inputs and the written specification."""
    family = str(fixture.get("family"))
    try:
        version, domain = VERSIONS[family]
    except KeyError as error:
        raise FixtureError(f"unsupported digest family: {family}") from error
    if fixture.get("specification_version") != version:
        raise FixtureError("fixture specification_version differs")
    routes = fixture.get("routes")
    if not isinstance(routes, list) or not routes:
        raise FixtureError("fixture routes must be a non-empty array")
    if fixture.get("route_count") != len(routes):
        raise FixtureError("route_count differs from routes")

    preimage = bytearray(domain)
    previous: bytes | None = None
    present = 0
    for route_value in routes:
        if not isinstance(route_value, dict):
            raise FixtureError("route must be an object")
        route = route_value
        try:
            workshop = uuid.UUID(str(route["workshop_id"])).bytes
            generation = int(route["projection_generation"])
        except (KeyError, ValueError) as error:
            raise FixtureError("invalid route identity") from error
        if previous is not None and previous >= workshop:
            raise FixtureError("routes are not strictly workshop ordered")
        previous = workshop
        rendered_bytes(route)
        disposition = str(route.get("disposition", "present"))
        present += disposition == "present"
        preimage.extend(workshop)
        try:
            preimage.extend(struct.pack(">q", generation))
        except struct.error as error:
            raise FixtureError("projection_generation exceeds i64") from error
        preimage.extend(framed(str(route["projection_digest"])))

        if family == "startup":
            preimage.extend(framed(disposition))
            preimage.extend(framed(str(route["action"])))
            preimage.extend(framed(str(route["rendered_digest"])))
        elif family == "route-set":
            preimage.extend(framed(disposition))
            applied = route.get("applied_rendered_digest")
            preimage.extend(struct.pack(">i", -1) if applied is None else framed(str(applied)))
            preimage.extend(framed(str(route["rendered_digest"])))
        else:
            preimage.extend(framed(str(route["applied_rendered_digest"])))
            preimage.extend(framed(str(route["rendered_digest"])))

    if "present_route_count" in fixture and fixture["present_route_count"] != present:
        raise FixtureError("present_route_count differs from routes")
    return bytes(preimage)


def digest(fixture: dict[str, object]) -> str:
    """Return the independent digest without consulting the frozen expectation."""
    return "sha256:" + hashlib.sha256(build_preimage(fixture)).hexdigest()


def verify_fixture(path: Path) -> None:
    """Verify one fixture's logical inputs, exact preimage, and expected digest."""
    fixture = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(fixture, dict):
        raise FixtureError(f"{path}: fixture root must be an object")
    preimage = build_preimage(fixture)
    if fixture.get("preimage_hex") != preimage.hex():
        raise FixtureError(f"{path}: frozen preimage differs")
    if fixture.get("expected_digest") != "sha256:" + hashlib.sha256(preimage).hexdigest():
        raise FixtureError(f"{path}: frozen digest differs")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, required=True)
    args = parser.parse_args()
    try:
        paths = sorted(args.verify.glob("*.json")) if args.verify.is_dir() else [args.verify]
        if not paths:
            raise FixtureError("no generation fixtures found")
        for path in paths:
            verify_fixture(path)
    except (FixtureError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print(f"Generation digest verification failed: {error}", file=sys.stderr)
        return 1
    print(f"Generation digest fixtures match: {len(paths)} verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
