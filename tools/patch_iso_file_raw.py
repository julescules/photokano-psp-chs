#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import shutil
from pathlib import Path

from pycdlib import PyCdlib


SECTOR_SIZE = 2048


def sha1_hex(path: Path) -> str:
    digest = hashlib.sha1()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch one ISO file by raw extent overwrite without changing ISO metadata.")
    parser.add_argument("source_iso", type=Path)
    parser.add_argument("replacement", type=Path)
    parser.add_argument("--iso-path", default="/PSP_GAME/INSDIR/DATA1.DNS")
    parser.add_argument("--out-iso", type=Path, required=True)
    args = parser.parse_args()

    if not args.source_iso.exists():
        raise SystemExit(f"missing source ISO: {args.source_iso}")
    if not args.replacement.exists():
        raise SystemExit(f"missing replacement: {args.replacement}")

    iso = PyCdlib()
    iso.open(str(args.source_iso))
    record = iso.get_record(iso_path=args.iso_path)
    extent = record.extent_location()
    size = record.data_length
    iso.close()

    replacement_size = args.replacement.stat().st_size
    if replacement_size != size:
        raise SystemExit(f"replacement size mismatch: {replacement_size} != {size}")
    replacement_sha1 = sha1_hex(args.replacement)

    args.out_iso.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.source_iso, args.out_iso)
    with args.out_iso.open("r+b") as out_handle, args.replacement.open("rb") as replacement_handle:
        out_handle.seek(extent * SECTOR_SIZE)
        for chunk in iter(lambda: replacement_handle.read(1024 * 1024), b""):
            out_handle.write(chunk)

    report = args.out_iso.with_suffix(args.out_iso.suffix + ".tsv")
    report.write_text(
        "\n".join(
            [
                "source_iso\tiso_path\textent\tbyte_offset\tsize\treplacement\tout_iso\treplacement_sha1\tout_iso_sha1",
                f"{args.source_iso.as_posix()}\t{args.iso_path}\t{extent}\t0x{extent * SECTOR_SIZE:x}\t{size}\t{args.replacement.as_posix()}\t{args.out_iso.as_posix()}\t{replacement_sha1}\t{sha1_hex(args.out_iso)}",
            ]
        ),
        encoding="utf-8",
    )

    print(f"wrote {args.out_iso}")
    print(f"report {report}")
    print(f"extent {extent}")
    print(f"byte_offset 0x{extent * SECTOR_SIZE:x}")
    print(f"replacement_sha1 {replacement_sha1}")
    print(f"out_iso_sha1 {sha1_hex(args.out_iso)}")


if __name__ == "__main__":
    main()
