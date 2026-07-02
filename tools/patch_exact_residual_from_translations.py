#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import re
import shutil
from pathlib import Path


CONTROL_RE = re.compile(r"\\[A-Za-z]+\d*|%\d*\$?[A-Za-z]|\{[^{}]+\}|\[[^\[\]]+\]")


def load_slot_map(path: Path) -> dict[str, tuple[str, bytes]]:
    mapping: dict[str, tuple[str, bytes]] = {}
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            slot_bytes = bytes.fromhex(row["slot_cp932_hex"])
            slot_char = row["slot_char"]
            if slot_bytes.decode("cp932") != slot_char:
                raise SystemExit(f"slot byte/label mismatch: {row}")
            mapping[row["simplified_char"]] = (slot_char, slot_bytes)
    return mapping


def encode_with_slots(text: str, mapping: dict[str, tuple[str, bytes]]) -> tuple[str, bytes, list[str]]:
    encoded_chars: list[str] = []
    encoded_parts: list[bytes] = []
    missing: list[str] = []
    for ch in text:
        if ch in mapping:
            replacement, replacement_bytes = mapping[ch]
        else:
            replacement = ch
            try:
                replacement_bytes = ch.encode("cp932")
            except UnicodeEncodeError:
                replacement_bytes = b""
        if not replacement_bytes and ch not in missing:
            missing.append(ch)
        encoded_chars.append(replacement)
        encoded_parts.append(replacement_bytes)
    if missing:
        return "".join(encoded_chars), b"", missing
    return "".join(encoded_chars), b"".join(encoded_parts), []


def control_tokens(text: str) -> list[str]:
    return CONTROL_RE.findall(text)


def load_translations(path: Path) -> dict[str, str]:
    translations: dict[str, str] = {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        if not reader.fieldnames or "source" not in reader.fieldnames or "translation" not in reader.fieldnames:
            raise SystemExit("translation TSV must contain source and translation columns")
        for row in reader:
            source = row.get("source", "")
            translation = row.get("translation", "")
            if not source or not translation:
                continue
            old = translations.get(source)
            if old is not None and old != translation:
                raise SystemExit(f"conflicting translations for {source!r}: {old!r} / {translation!r}")
            translations[source] = translation
    return translations


def parse_ids(raw: str) -> set[str]:
    return {part.strip() for part in raw.split(",") if part.strip()}


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch exact residual script strings from a source->translation TSV.")
    parser.add_argument("--residual", type=Path, required=True)
    parser.add_argument("--ids", required=True, help="comma-separated DATA1 file ids")
    parser.add_argument("--translations", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--sheet-out", type=Path, required=True)
    parser.add_argument("--encoded-out", type=Path, required=True)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--slot-map", type=Path, default=Path("exported_text/simplified_font_plan/slot_map.tsv"))
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args()

    target_ids = parse_ids(args.ids)
    translations = load_translations(args.translations)
    slot_map = load_slot_map(args.slot_map)

    with args.residual.open(encoding="utf-8-sig", newline="") as handle:
        residual_rows = [
            row
            for row in csv.DictReader(handle, delimiter="\t")
            if row.get("file_id") in target_ids and row.get("source") in translations
        ]

    if not residual_rows:
        raise SystemExit("no residual rows matched target ids/translations")

    if not args.allow_partial:
        with args.residual.open(encoding="utf-8-sig", newline="") as handle:
            missing = {
                row["source"]
                for row in csv.DictReader(handle, delimiter="\t")
                if row.get("file_id") in target_ids and row.get("source") not in translations
            }
        if missing:
            sample = "\n".join(sorted(missing)[:20])
            raise SystemExit(f"missing {len(missing)} translations for selected ids:\n{sample}")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.report_dir.mkdir(parents=True, exist_ok=True)
    args.sheet_out.parent.mkdir(parents=True, exist_ok=True)
    args.encoded_out.parent.mkdir(parents=True, exist_ok=True)

    by_file: dict[str, list[dict[str, str]]] = {}
    for row in residual_rows:
        by_file.setdefault(row["file_id"], []).append(row)

    patched_paths: dict[str, Path] = {}
    for file_id, rows in by_file.items():
        source_path = Path(rows[0]["current_path"])
        if not source_path.is_absolute():
            source_path = Path.cwd() / source_path
        out_path = args.out_dir / f"id{file_id}.dec.bin"
        shutil.copyfile(source_path, out_path)
        patched_paths[file_id] = out_path

    sheet_fields = ("file", "offset_hex", "source", "translation", "status", "file_id")
    encoded_fields = (
        "file",
        "offset_hex",
        "source",
        "translation",
        "slot_encoded_text",
        "source_cp932_len",
        "encoded_cp932_len",
        "fits_source_len",
        "missing_chars",
        "encoded_cp932_hex",
    )
    report_fields = (
        "relative_offset_hex",
        "source_len",
        "replacement_len",
        "source",
        "translation",
        "slot_encoded_text",
        "encoded_cp932_hex",
    )

    sheet_rows: list[dict[str, object]] = []
    encoded_rows: list[dict[str, object]] = []
    report_rows_by_file: dict[str, list[dict[str, object]]] = {file_id: [] for file_id in by_file}

    for file_id, rows in sorted(by_file.items(), key=lambda item: int(item[0])):
        data = bytearray(patched_paths[file_id].read_bytes())
        for row in sorted(rows, key=lambda item: int(item["offset_hex"], 16)):
            source = row["source"]
            translation = translations[source]
            if source.count("\n") != translation.count("\n"):
                raise SystemExit(f"newline mismatch at id{file_id} {row['offset_hex']}: {source!r} -> {translation!r}")
            if control_tokens(source) != control_tokens(translation):
                raise SystemExit(f"control token mismatch at id{file_id} {row['offset_hex']}: {source!r} -> {translation!r}")

            source_bytes = source.encode("cp932")
            offset = int(row["offset_hex"], 16)
            existing = bytes(data[offset : offset + len(source_bytes)])
            if existing != source_bytes:
                raise SystemExit(
                    f"source bytes mismatch at id{file_id} {row['offset_hex']}: "
                    f"{existing.hex()} != {source_bytes.hex()}"
                )

            slot_text, encoded_bytes, missing = encode_with_slots(translation, slot_map)
            if missing:
                raise SystemExit(f"missing slot chars at id{file_id} {row['offset_hex']}: {''.join(missing)}")
            if len(encoded_bytes) > len(source_bytes):
                raise SystemExit(
                    f"encoded text too long at id{file_id} {row['offset_hex']}: "
                    f"{len(encoded_bytes)} > {len(source_bytes)}"
                )

            data[offset : offset + len(source_bytes)] = encoded_bytes + b"\x00" * (len(source_bytes) - len(encoded_bytes))
            sheet_rows.append(
                {
                    "file": str(patched_paths[file_id]),
                    "offset_hex": row["offset_hex"],
                    "source": source,
                    "translation": translation,
                    "status": "translated",
                    "file_id": file_id,
                }
            )
            encoded_row = {
                "file": str(patched_paths[file_id]),
                "offset_hex": row["offset_hex"],
                "source": source,
                "translation": translation,
                "slot_encoded_text": slot_text,
                "source_cp932_len": len(source_bytes),
                "encoded_cp932_len": len(encoded_bytes),
                "fits_source_len": "yes",
                "missing_chars": "",
                "encoded_cp932_hex": encoded_bytes.hex(),
            }
            encoded_rows.append(encoded_row)
            report_rows_by_file[file_id].append(
                {
                    "relative_offset_hex": row["offset_hex"],
                    "source_len": len(source_bytes),
                    "replacement_len": len(encoded_bytes),
                    "source": source,
                    "translation": translation,
                    "slot_encoded_text": slot_text,
                    "encoded_cp932_hex": encoded_bytes.hex(),
                }
            )
        patched_paths[file_id].write_bytes(data)

    with args.sheet_out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=sheet_fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(sheet_rows)

    with args.encoded_out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=encoded_fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(encoded_rows)

    for file_id, report_rows in report_rows_by_file.items():
        report_path = args.report_dir / f"id{file_id}_exact_residual_patch.tsv"
        with report_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=report_fields, delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerows(report_rows)

    print(f"patched_files={len(patched_paths)} rows={len(sheet_rows)}")
    print(f"wrote {args.sheet_out}")
    print(f"wrote {args.encoded_out}")
    for file_id, out_path in sorted(patched_paths.items(), key=lambda item: int(item[0])):
        print(f"id{file_id}={out_path}")


if __name__ == "__main__":
    main()
