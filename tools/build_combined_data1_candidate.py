#!/usr/bin/env python3
"""Compress and inject multiple verified entries into one DATA1 candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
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


def parse_target(value: str) -> tuple[int, Path, Path]:
    parts = value.split("=", 2)
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("target must be ID=PATCHED_DEC=ORIGINAL_CRILAYLA")
    return int(parts[0]), Path(parts[1]), Path(parts[2])


def load_target_list(path: Path) -> list[tuple[int, Path, Path]]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = data.get("targets", data) if isinstance(data, dict) else data
        result = []
        for row in rows:
            result.append(
                (
                    int(row["file_id"]),
                    Path(row["patched_dec"]),
                    Path(row["original_crilayla"]),
                )
            )
        return result
    result = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                result.append(parse_target(line))
            except argparse.ArgumentTypeError as exc:
                raise SystemExit(f"{path}:{line_number}: {exc}") from exc
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("original", type=Path)
    parser.add_argument("--target", action="append", type=parse_target, default=[])
    parser.add_argument(
        "--target-list",
        type=Path,
        help="JSON with targets[{file_id,patched_dec,original_crilayla}] or text lines ID=PATCHED_DEC=ORIGINAL_CRILAYLA",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--compressed-dir", type=Path, required=True)
    parser.add_argument(
        "--compressor",
        type=Path,
        default=VENDOR / "CriCompressWrapper.exe",
    )
    args = parser.parse_args()

    target_rows = list(args.target)
    if args.target_list:
        target_rows.extend(load_target_list(args.target_list))
    if not target_rows:
        raise SystemExit("at least one --target or --target-list entry is required")
    targets = {file_id: (dec, original_cri) for file_id, dec, original_cri in target_rows}
    if len(targets) != len(target_rows):
        raise SystemExit("duplicate target ID")
    required = [args.original, args.compressor]
    required.extend(path for pair in targets.values() for path in pair)
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise SystemExit("missing input: " + ", ".join(missing))

    cpk = CPK(str(args.original))
    toc = cpk.tables["TOC"]
    toc_offset = int(cpk.tables["CPK"]["TocOffset"][0])
    toc_size = int(cpk.tables["CPK"]["TocSize"][0])
    content_offset = int(cpk.tables["CPK"]["ContentOffset"][0])
    relative_base = min(value for value in (toc_offset, content_offset) if value > 0)
    original_data = args.original.read_bytes()
    output_data = bytearray(original_data)
    toc_payload_start = toc_offset + 0x10
    toc_payload = original_data[toc_payload_start : toc_offset + toc_size]

    args.compressed_dir.mkdir(parents=True, exist_ok=True)
    reports: list[dict[str, object]] = []
    declared_ranges: list[tuple[int, int, int]] = []
    for file_id, (dec_path, original_cri_path) in sorted(targets.items()):
        try:
            row_index = toc["ID"].index(file_id)
        except ValueError as exc:
            raise SystemExit(f"DATA1 TOC does not contain id{file_id}") from exc
        file_offset = int(toc["FileOffset"][row_index])
        file_size = int(toc["FileSize"][row_index])
        extract_size = int(toc["ExtractSize"][row_index])
        later = [int(value) for value in toc["FileOffset"] if int(value) > file_offset]
        next_offset = min(later) if later else len(original_data) - relative_base
        allocation_size = next_offset - file_offset
        physical_offset = relative_base + file_offset

        original_cri = original_cri_path.read_bytes()
        original_slot = original_data[physical_offset : physical_offset + file_size]
        if original_slot != original_cri:
            raise SystemExit(f"id{file_id}: original slot differs from extracted CRILAYLA")

        compressed_path = args.compressed_dir / f"id{file_id}.crilayla"
        expected = dec_path.read_bytes()
        storage_kind = "crilayla" if original_cri.startswith(b"CRILAYLA") else "raw"
        if storage_kind == "crilayla":
            subprocess.run(
                [str(args.compressor), str(dec_path), str(compressed_path)],
                check=True,
            )
            replacement = compressed_path.read_bytes()
            if not replacement.startswith(b"CRILAYLA"):
                raise SystemExit(f"id{file_id}: compressor output lacks CRILAYLA header")
            roundtrip = uncompress(
                replacement,
                uncompressed_size=0,
                extract_size=extract_size,
                file_size=len(replacement),
            )
            if roundtrip != expected:
                raise SystemExit(f"id{file_id}: CRILAYLA roundtrip mismatch")
            compressed_sha256 = hashlib.sha256(replacement).hexdigest().upper()
            compressed_report_path = str(compressed_path)
        else:
            replacement = expected
            if len(replacement) != extract_size:
                raise SystemExit(
                    f"id{file_id}: raw replacement size {len(replacement)} != ExtractSize {extract_size}"
                )
            if compressed_path.exists():
                compressed_path.unlink()
            compressed_sha256 = ""
            compressed_report_path = ""

        if len(replacement) > allocation_size:
            raise SystemExit(
                f"id{file_id}: replacement size {len(replacement)} exceeds allocation {allocation_size}"
            )

        row_tail = struct.pack(">IIQI", file_size, extract_size, file_offset, file_id)
        if toc_payload.count(row_tail) != 1:
            raise SystemExit(f"id{file_id}: could not uniquely locate TOC row")
        file_size_position = toc_payload_start + toc_payload.index(row_tail)
        output_data[physical_offset : physical_offset + len(replacement)] = replacement
        output_data[file_size_position : file_size_position + 4] = struct.pack(
            ">I", len(replacement)
        )
        declared_ranges.append(
            (physical_offset, physical_offset + max(file_size, len(replacement)), file_id)
        )
        reports.append(
            {
                "file_id": file_id,
                "storage_kind": storage_kind,
                "patched_dec": str(dec_path),
                "original_crilayla": str(original_cri_path),
                "compressed": compressed_report_path,
                "physical_offset": physical_offset,
                "original_file_size": file_size,
                "compressed_file_size": len(replacement),
                "growth_bytes": max(0, len(replacement) - file_size),
                "allocation_size": allocation_size,
                "extract_size": extract_size,
                "toc_file_size_position": file_size_position,
                "patched_dec_sha256": hashlib.sha256(expected).hexdigest().upper(),
                "compressed_sha256": compressed_sha256,
                "roundtrip_exact": True,
            }
        )

    for index, left in enumerate(declared_ranges):
        for right in declared_ranges[index + 1 :]:
            if max(left[0], right[0]) < min(left[1], right[1]):
                raise SystemExit(f"target ranges overlap: id{left[2]} and id{right[2]}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(output_data)
    if args.out.stat().st_size != args.original.stat().st_size:
        raise SystemExit("output DATA1 size changed")

    output_cpk = CPK(str(args.out))
    output_toc = output_cpk.tables["TOC"]
    for report in reports:
        file_id = int(report["file_id"])
        row = output_toc["ID"].index(file_id)
        if int(output_toc["FileSize"][row]) != int(report["compressed_file_size"]):
            raise SystemExit(f"id{file_id}: output TOC FileSize mismatch")
        if int(output_toc["ExtractSize"][row]) != int(report["extract_size"]):
            raise SystemExit(f"id{file_id}: output TOC ExtractSize changed")

    manifest = {
        "schema": "photokano-combined-data1-candidate-v1",
        "status": "STATIC_BUILT_PENDING_COMBINED_VERIFICATION",
        "original": str(args.original),
        "output": str(args.out),
        "target_count": len(reports),
        "original_sha256": sha256_file(args.original),
        "output_sha256": sha256_file(args.out),
        "size_preserved": True,
        "targets": reports,
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"status={manifest['status']} targets={len(reports)} "
        f"growth_targets={sum(int(row['growth_bytes']) > 0 for row in reports)}"
    )
    print(f"wrote {args.out}")
    print(f"wrote {args.manifest}")


if __name__ == "__main__":
    main()
