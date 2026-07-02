#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import hashlib
import re
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from encode_simplified_with_slots import encode_with_slots, load_slot_map


DEFAULT_EBOOT = Path("localization_assets/working/iso_extract_original/EBOOT.BIN")
DEFAULT_SLOT_MAP = Path("localization_assets/character_mapping/global_slot_map_full_final_relaxed.tsv")
DEFAULT_TRANSLATIONS = Path("translations/ui_text/eboot_runtime_ui_translations.tsv")
DEFAULT_OUT_DIR = Path("localization_assets/working/runtime_eboot_patch")
KEYS_RS = Path("tools/vendor/r-psp-decrypter-master/src/keys.rs")
KIRK_ENGINE_RS = Path("tools/vendor/r-psp-decrypter-master/src/kirk_lib/kirk_engine.rs")

EBOOT_TAG_D91613F0 = 0xD91613F0
TYPE2_KEY_ID = 0x5D
PSP_HEADER_SIZE = 0x150


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_byte_array(name: str, text: str) -> bytes:
    match = re.search(rf"{re.escape(name)}[^=]*=\s*\[(.*?)\]\s*;", text, re.S)
    if not match:
        raise SystemExit(f"array not found in key source: {name}")
    values = re.findall(r"0x[0-9A-Fa-f]+|\d+", match.group(1))
    return bytes(int(value, 0) for value in values)


def parse_keyvault(text: str) -> list[bytes]:
    start = text.index("static KEYVAULT")
    end = text.index("static KIRK1_KEY")
    block = text[start:end]
    keys: list[bytes] = []
    for match in re.finditer(r"\[([^\[\]]+)\]", block):
        values = re.findall(r"0x[0-9A-Fa-f]+|\d+", match.group(1))
        if len(values) == 16:
            keys.append(bytes(int(value, 0) for value in values))
    if len(keys) != 0x80:
        raise SystemExit(f"failed to parse keyvault: got {len(keys)} entries")
    return keys


def aes_cbc_decrypt(key: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError(f"AES-CBC input is not block aligned: {len(data)}")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def decrypt_type2_eboot_to_elf(eboot: bytes) -> tuple[bytes, dict[str, object]]:
    tag = struct.unpack_from("<I", eboot, 0xD0)[0]
    if tag != EBOOT_TAG_D91613F0:
        raise SystemExit(f"unsupported EBOOT tag: 0x{tag:08x}")

    kirk_text = KIRK_ENGINE_RS.read_text(encoding="utf-8")
    keys_text = KEYS_RS.read_text(encoding="utf-8")
    keyvault = parse_keyvault(kirk_text)
    kirk1_key = parse_byte_array("KIRK1_KEY", kirk_text)
    seed = parse_byte_array("KEY_D91613F0", keys_text)

    def kirk7(buf: bytes) -> bytes:
        return aes_cbc_decrypt(keyvault[TYPE2_KEY_ID], buf)

    expanded_seed = bytearray(0x90)
    for index in range(0, 0x90, 0x10):
        expanded_seed[index : index + 0x10] = seed
        expanded_seed[index] = index // 0x10
    xorbuf = kirk7(bytes(expanded_seed))

    type2 = bytearray(0x150)
    type2[0:4] = eboot[0xD0:0xD4]
    type2[0x5C:0x6C] = eboot[0x140:0x150]
    type2[0x6C:0x80] = eboot[0x12C:0x140]
    type2[0x80:0xB0] = eboot[0x80:0xB0]
    type2[0xB0:0xC0] = eboot[0xC0:0xD0]
    type2[0xC0:0xD0] = eboot[0xB0:0xC0]
    type2[0xD0:0x150] = eboot[0:0x80]
    type2[0x5C:0xBC] = kirk7(bytes(type2[0x5C:0xBC]))

    digest = hashlib.sha1()
    digest.update(type2[0:4])
    digest.update(xorbuf[0:0x10])
    digest.update(bytes(0x58))
    digest.update(type2[0x5C:0x6C])
    digest.update(type2[0x80:0xC0])
    digest.update(type2[0xC0:0xD0])
    digest.update(type2[0xD0:0x150])
    calculated = digest.digest()
    stored = bytes(type2[0x6C:0x80])
    if calculated != stored:
        raise SystemExit(
            "type2 header validation failed: "
            f"calculated={calculated.hex()} stored={stored.hex()}"
        )

    final_kirk_block = bytearray(0x90)
    final_kirk_block[0x70:0x80] = type2[0xC0:0xD0]
    kirk_header = bytearray(0x40)
    for index in range(0x40):
        kirk_header[index] = type2[0x80 + index] ^ xorbuf[0x10 + index]
    kirk_header[:] = kirk7(bytes(kirk_header))
    for index in range(0x40):
        kirk_header[index] ^= xorbuf[0x10 + 0x40 + index]
    final_kirk_block[0:0x40] = kirk_header
    final_kirk_block[0x60:0x64] = struct.pack("<I", 1)

    mode = struct.unpack_from("<I", final_kirk_block, 0x60)[0]
    if mode != 1:
        raise SystemExit(f"unexpected KIRK mode after header decrypt: {mode}")
    real_size = struct.unpack_from("<I", final_kirk_block, 0x70)[0]
    padded_size = real_size if real_size % 16 == 0 else real_size + (16 - real_size % 16)
    payload_start = PSP_HEADER_SIZE
    payload_end = payload_start + padded_size
    if payload_end > len(eboot):
        raise SystemExit(f"decrypted payload exceeds EBOOT size: 0x{payload_end:x} > 0x{len(eboot):x}")

    decrypted_keys = aes_cbc_decrypt(kirk1_key, bytes(final_kirk_block[0:0x20]))
    clean_aes_key = decrypted_keys[0:0x10]
    payload = aes_cbc_decrypt(clean_aes_key, eboot[payload_start:payload_end])
    decrypted = bytearray(eboot)
    decrypted[payload_start:payload_end] = payload

    elf_offset = decrypted.find(b"\x7fELF")
    if elf_offset < 0:
        raise SystemExit("ELF magic not found after EBOOT decrypt")
    elf = bytes(decrypted[elf_offset:])
    return elf, {
        "tag": f"0x{tag:08x}",
        "real_size": real_size,
        "padded_size": padded_size,
        "elf_offset": elf_offset,
        "elf_size": len(elf),
        "type2_sha1": calculated.hex(),
    }


def read_translation_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def make_payload(source_bytes: bytes, replacement_bytes: bytes) -> bytes:
    if len(replacement_bytes) > len(source_bytes):
        raise ValueError("replacement longer than source")
    if len(replacement_bytes) == len(source_bytes):
        return replacement_bytes
    remaining = len(source_bytes) - len(replacement_bytes)
    return replacement_bytes + b"\x00" + bytes(remaining - 1)


def patch_elf(
    elf: bytes,
    rows: list[dict[str, str]],
    slot_map_path: Path,
) -> tuple[bytes, list[dict[str, object]]]:
    mapping = load_slot_map(slot_map_path)
    patched = bytearray(elf)
    report: list[dict[str, object]] = []
    operations: list[dict[str, object]] = []

    for row in rows:
        offset = int(row["offset_hex"], 16)
        source = row["source"]
        translation = row["translation"]
        source_bytes = source.encode("cp932")
        actual = bytes(elf[offset : offset + len(source_bytes)])
        if actual != source_bytes:
            raise SystemExit(
                f"source mismatch at {row['offset_hex']} {row['key']}: "
                f"expected={source_bytes.hex()} actual={actual.hex()}"
            )

        slot_text, replacement_bytes, missing = encode_with_slots(translation, mapping)
        if missing:
            raise SystemExit(f"missing slot chars for {row['key']}: {''.join(missing)}")
        if len(replacement_bytes) > len(source_bytes):
            raise SystemExit(
                f"replacement too long for {row['key']}: "
                f"{len(replacement_bytes)} > {len(source_bytes)}"
            )

        payload = make_payload(source_bytes, replacement_bytes)
        operations.append(
            {
                "key": row["key"],
                "offset_hex": row["offset_hex"],
                "offset": offset,
                "source_len": len(source_bytes),
                "source": source,
                "translation": translation,
                "slot_encoded_text": slot_text,
                "source_cp932_len": len(source_bytes),
                "encoded_cp932_len": len(replacement_bytes),
                "encoded_cp932_hex": replacement_bytes.hex(),
                "payload_hex": payload.hex(),
                "payload": payload,
            }
        )

    occupied: list[tuple[int, int, str]] = []
    for operation in sorted(operations, key=lambda item: (-int(item["source_len"]), int(item["offset"]))):
        start = int(operation["offset"])
        end = start + int(operation["source_len"])
        overlap = next((key for left, right, key in occupied if start < right and end > left), "")
        if overlap:
            report.append(
                {
                    "key": operation["key"],
                    "offset_hex": operation["offset_hex"],
                    "source": operation["source"],
                    "translation": operation["translation"],
                    "slot_encoded_text": operation["slot_encoded_text"],
                    "source_cp932_len": operation["source_cp932_len"],
                    "encoded_cp932_len": operation["encoded_cp932_len"],
                    "encoded_cp932_hex": operation["encoded_cp932_hex"],
                    "payload_hex": operation["payload_hex"],
                    "status": f"SKIPPED_OVERLAP:{overlap}",
                }
            )
            continue
        patched[start:end] = operation["payload"]  # type: ignore[index]
        occupied.append((start, end, str(operation["key"])))
        report.append(
            {
                "key": operation["key"],
                "offset_hex": operation["offset_hex"],
                "source": operation["source"],
                "translation": operation["translation"],
                "slot_encoded_text": operation["slot_encoded_text"],
                "source_cp932_len": operation["source_cp932_len"],
                "encoded_cp932_len": operation["encoded_cp932_len"],
                "encoded_cp932_hex": operation["encoded_cp932_hex"],
                "payload_hex": operation["payload_hex"],
                "status": "APPLIED",
            }
        )

    return bytes(patched), report


def write_report(path: Path, rows: list[dict[str, object]]) -> None:
    fieldnames = (
        "key",
        "offset_hex",
        "source",
        "translation",
        "slot_encoded_text",
        "source_cp932_len",
        "encoded_cp932_len",
        "encoded_cp932_hex",
        "payload_hex",
        "status",
    )
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch fixed runtime UI strings in decrypted PhotoKano EBOOT ELF.")
    parser.add_argument("--source-eboot", type=Path, default=DEFAULT_EBOOT)
    parser.add_argument("--slot-map", type=Path, default=DEFAULT_SLOT_MAP)
    parser.add_argument("--translations", type=Path, default=DEFAULT_TRANSLATIONS)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--label", default="UIFIX20260629A")
    args = parser.parse_args()

    source_eboot = args.source_eboot.read_bytes()
    elf, decrypt_meta = decrypt_type2_eboot_to_elf(source_eboot)
    rows = read_translation_rows(args.translations)
    patched_elf, report = patch_elf(elf, rows, args.slot_map)
    applied_rows = sum(1 for row in report if row.get("status") == "APPLIED")
    skipped_rows = len(report) - applied_rows

    if len(patched_elf) > len(source_eboot):
        raise SystemExit(f"patched ELF cannot fit original EBOOT extent: {len(patched_elf)} > {len(source_eboot)}")
    replacement = patched_elf + bytes(len(source_eboot) - len(patched_elf))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    elf_path = args.out_dir / f"PhotoKano_runtime_eboot_{args.label}.elf"
    replacement_path = args.out_dir / f"PhotoKano_runtime_eboot_{args.label}_plain_padded.bin"
    report_path = args.out_dir / f"PhotoKano_runtime_eboot_{args.label}_patch_report.tsv"
    meta_path = args.out_dir / f"PhotoKano_runtime_eboot_{args.label}_manifest.tsv"

    elf_path.write_bytes(patched_elf)
    replacement_path.write_bytes(replacement)
    write_report(report_path, report)
    with meta_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(["key", "value"])
        writer.writerow(["source_eboot", args.source_eboot.as_posix()])
        writer.writerow(["source_eboot_size", len(source_eboot)])
        writer.writerow(["source_eboot_sha256", sha256_hex(source_eboot)])
        for key, value in decrypt_meta.items():
            writer.writerow([key, value])
        writer.writerow(["input_rows", len(rows)])
        writer.writerow(["report_rows", len(report)])
        writer.writerow(["applied_rows", applied_rows])
        writer.writerow(["skipped_overlap_rows", skipped_rows])
        writer.writerow(["patched_elf", elf_path.as_posix()])
        writer.writerow(["patched_elf_size", len(patched_elf)])
        writer.writerow(["patched_elf_sha256", sha256_hex(patched_elf)])
        writer.writerow(["replacement_eboot", replacement_path.as_posix()])
        writer.writerow(["replacement_eboot_size", len(replacement)])
        writer.writerow(["replacement_eboot_sha256", sha256_hex(replacement)])
        writer.writerow(["report", report_path.as_posix()])

    print(f"input_rows={len(rows)} applied_rows={applied_rows} skipped_overlap_rows={skipped_rows}")
    print(f"wrote {elf_path}")
    print(f"wrote {replacement_path}")
    print(f"report {report_path}")
    print(f"manifest {meta_path}")
    print(f"replacement_sha256 {sha256_hex(replacement)}")


if __name__ == "__main__":
    main()
