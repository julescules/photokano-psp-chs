#!/usr/bin/env python3
from __future__ import annotations

import argparse
from bisect import bisect_right
import hashlib
import json
import struct
import sys
import types
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "tools" / "vendor"
sys.path.insert(0, str(VENDOR))

cri_stub = types.ModuleType("CriCodecs")
cri_stub.CriLaylaDecompress = lambda data: data
sys.modules.setdefault("CriCodecs", cri_stub)

from cpktools_crilayla import uncompress  # noqa: E402
from pycricodecs_cpk import CPK  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def parse_target(value: str) -> tuple[int, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("target must be ID=EXPECTED_DEC")
    raw_id, raw_path = value.split("=", 1)
    return int(raw_id), Path(raw_path)


def load_target_list(path: Path) -> list[tuple[int, Path]]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = data.get("targets", data) if isinstance(data, dict) else data
        return [(int(row["file_id"]), Path(row["patched_dec"])) for row in rows]
    result: list[tuple[int, Path]] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                result.append(parse_target(line))
            except argparse.ArgumentTypeError as exc:
                raise SystemExit(f"{path}:{line_number}: {exc}") from exc
    return result


def in_ranges(index: int, ranges: list[tuple[int, int]]) -> bool:
    position = bisect_right(ranges, (index, sys.maxsize)) - 1
    return position >= 0 and ranges[position][0] <= index < ranges[position][1]


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if not result or start > result[-1][1]:
            result.append((start, end))
            continue
        result[-1] = (result[-1][0], max(result[-1][1], end))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a combined in-place DATA1 CPK patch.")
    parser.add_argument("original", type=Path)
    parser.add_argument("patched", type=Path)
    parser.add_argument("--target", action="append", type=parse_target, default=[])
    parser.add_argument(
        "--target-list",
        type=Path,
        help="JSON with targets[{file_id,patched_dec,...}] or text lines ID=EXPECTED_DEC",
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.original.stat().st_size != args.patched.stat().st_size:
        raise SystemExit("DATA1 size changed")
    target_rows = list(args.target)
    if args.target_list:
        target_rows.extend(load_target_list(args.target_list))
    if not target_rows:
        raise SystemExit("at least one --target or --target-list entry is required")
    target_paths = dict(target_rows)
    if len(target_paths) != len(target_rows):
        raise SystemExit("duplicate target ID")

    original_cpk = CPK(str(args.original))
    patched_cpk = CPK(str(args.patched))
    original_toc = original_cpk.tables["TOC"]
    patched_toc = patched_cpk.tables["TOC"]
    toc_offset = int(original_cpk.tables["CPK"]["TocOffset"][0])
    toc_size = int(original_cpk.tables["CPK"]["TocSize"][0])
    content_offset = int(original_cpk.tables["CPK"]["ContentOffset"][0])
    relative_base = min(value for value in (toc_offset, content_offset) if value > 0)

    allowed_ranges: list[tuple[int, int]] = []
    target_reports: list[dict[str, object]] = []
    with args.original.open("rb") as original_stream:
        original_stream.seek(toc_offset + 0x10)
        original_toc_payload = original_stream.read(toc_size - 0x10)

    for file_id, expected_path in sorted(target_paths.items()):
        original_row = original_toc["ID"].index(file_id)
        patched_row = patched_toc["ID"].index(file_id)
        original_offset = int(original_toc["FileOffset"][original_row])
        patched_offset = int(patched_toc["FileOffset"][patched_row])
        original_size = int(original_toc["FileSize"][original_row])
        patched_size = int(patched_toc["FileSize"][patched_row])
        original_extract = int(original_toc["ExtractSize"][original_row])
        patched_extract = int(patched_toc["ExtractSize"][patched_row])
        if patched_offset != original_offset or patched_extract != original_extract:
            raise SystemExit(f"id{file_id}: FileOffset or ExtractSize changed")
        later_offsets = [
            int(value)
            for value in original_toc["FileOffset"]
            if int(value) > original_offset
        ]
        next_offset = min(later_offsets) if later_offsets else args.original.stat().st_size - relative_base
        allocation_size = next_offset - original_offset
        if patched_size > allocation_size:
            raise SystemExit(
                f"id{file_id}: FileSize {patched_size} exceeds allocation "
                f"before next entry ({allocation_size})"
            )

        physical_offset = relative_base + original_offset
        allowed_ranges.append(
            (physical_offset, physical_offset + max(original_size, patched_size))
        )
        row_tail = struct.pack(">IIQI", original_size, original_extract, original_offset, file_id)
        if original_toc_payload.count(row_tail) != 1:
            raise SystemExit(f"id{file_id}: could not uniquely locate original TOC row")
        row_position = original_toc_payload.index(row_tail)
        file_size_position = toc_offset + 0x10 + row_position
        allowed_ranges.append((file_size_position, file_size_position + 4))

        with args.patched.open("rb") as patched_stream:
            patched_stream.seek(physical_offset)
            logical_blob = patched_stream.read(patched_size)
        expected = expected_path.read_bytes()
        if logical_blob.startswith(b"CRILAYLA"):
            storage_kind = "crilayla"
            decoded = uncompress(
                logical_blob,
                uncompressed_size=0,
                extract_size=patched_extract,
                file_size=patched_size,
            )
        else:
            storage_kind = "raw"
            decoded = logical_blob
        if decoded != expected:
            raise SystemExit(f"id{file_id}: decompressed output differs from expected dec")
        target_reports.append(
            {
                "file_id": file_id,
                "storage_kind": storage_kind,
                "physical_offset": physical_offset,
                "original_file_size": original_size,
                "patched_file_size": patched_size,
                "allocation_size": allocation_size,
                "growth_bytes": max(0, patched_size - original_size),
                "extract_size": original_extract,
                "toc_file_size_position": file_size_position,
                "expected_dec": str(expected_path),
                "expected_dec_sha256": hashlib.sha256(expected).hexdigest().upper(),
                "roundtrip_exact": True,
            }
        )
    allowed_ranges = merge_ranges(allowed_ranges)

    target_ids = set(target_paths)
    for index, file_id in enumerate(original_toc["ID"]):
        patched_index = patched_toc["ID"].index(file_id)
        if int(original_toc["FileOffset"][index]) != int(patched_toc["FileOffset"][patched_index]):
            raise SystemExit(f"id{file_id}: unexpected FileOffset change")
        if int(original_toc["ExtractSize"][index]) != int(patched_toc["ExtractSize"][patched_index]):
            raise SystemExit(f"id{file_id}: unexpected ExtractSize change")
        if file_id not in target_ids and int(original_toc["FileSize"][index]) != int(patched_toc["FileSize"][patched_index]):
            raise SystemExit(f"id{file_id}: unexpected FileSize change")

    changed_bytes = 0
    changed_outside = 0
    offset = 0
    with args.original.open("rb") as left, args.patched.open("rb") as right:
        while True:
            left_chunk = left.read(1024 * 1024)
            right_chunk = right.read(1024 * 1024)
            if not left_chunk and not right_chunk:
                break
            if len(left_chunk) != len(right_chunk):
                raise SystemExit("chunk size mismatch")
            if left_chunk == right_chunk:
                offset += len(left_chunk)
                continue
            for local_index, (before, after) in enumerate(zip(left_chunk, right_chunk, strict=True)):
                if before == after:
                    continue
                changed_bytes += 1
                if not in_ranges(offset + local_index, allowed_ranges):
                    changed_outside += 1
            offset += len(left_chunk)
    if changed_outside:
        raise SystemExit(f"{changed_outside} bytes changed outside target slots and TOC fields")

    report = {
        "status": "PASS_COMBINED_DATA1_STATIC",
        "original": str(args.original),
        "patched": str(args.patched),
        "size": args.patched.stat().st_size,
        "original_sha256": sha256_file(args.original),
        "patched_sha256": sha256_file(args.patched),
        "target_ids": sorted(target_ids),
        "changed_bytes": changed_bytes,
        "changed_bytes_outside_declared_ranges": changed_outside,
        "toc_untargeted_rows_unchanged": True,
        "targets": target_reports,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"status={report['status']} targets={','.join(map(str, sorted(target_ids)))} "
        f"changed_bytes={changed_bytes} outside={changed_outside}"
    )
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
