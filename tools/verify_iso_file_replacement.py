#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from pycdlib import PyCdlib


SECTOR_SIZE = 2048


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def iso_record(path: Path, iso_path: str) -> tuple[int, int]:
    iso = PyCdlib()
    iso.open(str(path))
    try:
        record = iso.get_record(iso_path=iso_path)
        return int(record.extent_location()), int(record.data_length)
    finally:
        iso.close()


def file_matches_iso_region(file_path: Path, iso_path: Path, byte_offset: int, size: int) -> bool:
    remaining = size
    with file_path.open("rb") as left, iso_path.open("rb") as right:
        right.seek(byte_offset)
        while remaining:
            chunk_size = min(1024 * 1024, remaining)
            left_chunk = left.read(chunk_size)
            right_chunk = right.read(chunk_size)
            if len(left_chunk) != chunk_size or len(right_chunk) != chunk_size:
                return False
            if left_chunk != right_chunk:
                return False
            remaining -= chunk_size
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify an equal-size raw file replacement inside an ISO.")
    parser.add_argument("source_iso", type=Path)
    parser.add_argument("patched_iso", type=Path)
    parser.add_argument("replacement", type=Path)
    parser.add_argument("--iso-path", default="/PSP_GAME/INSDIR/DATA1.DNS")
    parser.add_argument(
        "--expected-source",
        type=Path,
        help="Require the source ISO entry to match this clean baseline before accepting the replacement.",
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.source_iso.stat().st_size != args.patched_iso.stat().st_size:
        raise SystemExit("ISO size changed")
    source_extent, source_size = iso_record(args.source_iso, args.iso_path)
    patched_extent, patched_size = iso_record(args.patched_iso, args.iso_path)
    if (source_extent, source_size) != (patched_extent, patched_size):
        raise SystemExit("ISO directory extent or size changed")
    replacement_size = args.replacement.stat().st_size
    if replacement_size != source_size:
        raise SystemExit(f"replacement size mismatch: {replacement_size} != {source_size}")

    byte_offset = source_extent * SECTOR_SIZE
    source_embedded_matches_expected = None
    expected_source_sha256 = None
    if args.expected_source:
        expected_source_size = args.expected_source.stat().st_size
        if expected_source_size != source_size:
            raise SystemExit(f"expected source size mismatch: {expected_source_size} != {source_size}")
        if not file_matches_iso_region(args.expected_source, args.source_iso, byte_offset, source_size):
            raise SystemExit("source ISO entry does not match the expected clean baseline")
        source_embedded_matches_expected = True
        expected_source_sha256 = sha256_file(args.expected_source)
    if not file_matches_iso_region(args.replacement, args.patched_iso, byte_offset, source_size):
        raise SystemExit("embedded ISO file does not match replacement")

    with args.patched_iso.open("rb") as handle:
        handle.seek(0x8001)
        cd001 = handle.read(5) == b"CD001"
    if not cd001:
        raise SystemExit("ISO9660 CD001 signature missing")

    allowed_start = byte_offset
    allowed_end = byte_offset + source_size
    changed_bytes = 0
    changed_outside = 0
    offset = 0
    with args.source_iso.open("rb") as left, args.patched_iso.open("rb") as right:
        while True:
            left_chunk = left.read(1024 * 1024)
            right_chunk = right.read(1024 * 1024)
            if not left_chunk and not right_chunk:
                break
            if len(left_chunk) != len(right_chunk):
                raise SystemExit("ISO chunk length mismatch")
            if left_chunk == right_chunk:
                offset += len(left_chunk)
                continue
            for local_index, (before, after) in enumerate(zip(left_chunk, right_chunk, strict=True)):
                if before == after:
                    continue
                changed_bytes += 1
                absolute = offset + local_index
                if not (allowed_start <= absolute < allowed_end):
                    changed_outside += 1
            offset += len(left_chunk)
    if changed_outside:
        raise SystemExit(f"{changed_outside} bytes changed outside {args.iso_path}")

    report = {
        "status": "PASS_ISO_FILE_REPLACEMENT",
        "source_iso": str(args.source_iso),
        "patched_iso": str(args.patched_iso),
        "replacement": str(args.replacement),
        "iso_path": args.iso_path,
        "extent": source_extent,
        "byte_offset": byte_offset,
        "size": source_size,
        "iso_size_preserved": True,
        "directory_record_preserved": True,
        "cd001_present": True,
        "embedded_file_matches_replacement": True,
        "source_embedded_matches_expected": source_embedded_matches_expected,
        "expected_source_sha256": expected_source_sha256,
        "changed_bytes": changed_bytes,
        "changed_bytes_outside_extent": changed_outside,
        "source_iso_sha256": sha256_file(args.source_iso),
        "patched_iso_sha256": sha256_file(args.patched_iso),
        "replacement_sha256": sha256_file(args.replacement),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"status={report['status']} extent={source_extent} "
        f"changed_bytes={changed_bytes} outside={changed_outside}"
    )
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
