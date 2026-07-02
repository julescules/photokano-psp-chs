#!/usr/bin/env python3
"""
Crack the PGD key for DATA4.DNS.

Strategy:
1. Extract DATA4.DNS from the ISO (or use an already-extracted copy).
2. Locate "DATA4.DNS" string in the decrypted EBOOT.
3. Scan a wide window around that reference for candidate 16-byte keys.
4. Also try the known DATA1/2/3 keys (in case DATA4 shares one).
5. Also try ASCII pattern keys like "FTKNPSPGAMEDATA4".
6. For each candidate, attempt PGD header decryption and validate.
7. For any hit, decrypt a sample and score it.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

# Ensure tools/ is in path
sys.path.insert(0, str(Path(__file__).parent))

from try_pgd_decrypt import decrypt_pgd_stream, decrypt_pgd, parse_keyvault, score


def extract_from_iso(iso_path: Path, inner_path: str, out_path: Path) -> None:
    """Extract a file from a UMD ISO by searching for PGD magic at known offset."""
    data = iso_path.read_bytes()
    # Search for the filename string in the ISO directory structure
    needle = inner_path.split("/")[-1].encode("ascii")
    # For PSP UMD, files in INSDIR are typically at known offsets
    # Let's just search for the PGD magic preceded by DATA4 area
    # Actually, let's scan the ISO for the PGD header signature near expected size
    
    # Better approach: scan for all PGD magic bytes and check sizes
    target_size = 15957904  # Known size from resource_inventory.md
    target_sha256 = "b906d2df31d69482fc7334fbe18f1063f7e688e8f0df7ad40360246da209dcf7"
    
    # UMD ISO sector size is 2048 bytes
    sector_size = 2048
    found = False
    pos = 0
    while pos < len(data) - 4:
        pos = data.find(b"\x00PGD", pos)
        if pos < 0:
            break
        # Check if this is sector-aligned (PGD files start at sector boundaries)
        if pos % sector_size == 0:
            candidate = data[pos:pos + target_size]
            if len(candidate) == target_size:
                sha = hashlib.sha256(candidate).hexdigest()
                if sha == target_sha256:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(candidate)
                    print(f"Extracted DATA4.DNS ({target_size} bytes) to {out_path}")
                    print(f"SHA-256: {sha}")
                    found = True
                    break
        pos += 1
    
    if not found:
        # Fallback: try every PGD occurrence
        pos = 0
        candidates = []
        while pos < len(data) - 4:
            pos = data.find(b"\x00PGD", pos)
            if pos < 0:
                break
            candidates.append(pos)
            pos += 1
        print(f"Found {len(candidates)} PGD headers in ISO")
        for p in candidates:
            candidate = data[p:p + target_size]
            if len(candidate) >= target_size:
                sha = hashlib.sha256(candidate[:target_size]).hexdigest()
                print(f"  offset=0x{p:x} sha256={sha[:16]}...")
                if sha == target_sha256:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(candidate[:target_size])
                    print(f"  -> MATCH! Extracted to {out_path}")
                    found = True
                    break
    
    if not found:
        raise SystemExit(f"Could not find DATA4.DNS in ISO (expected SHA-256: {target_sha256})")


def test_header_quick(pgd_data: bytes, key: bytes, keyvault: list[bytes]) -> dict | None:
    """Quick PGD header validation without full decryption."""
    if len(pgd_data) < 0x90:
        return None
    version = int.from_bytes(pgd_data[4:8], "little")
    header_mode = int.from_bytes(pgd_data[8:12], "little")
    if version != 1 or header_mode not in (1, 2):
        return None
    
    header_buf = pgd_data[0x10:0x20] + pgd_data[0x30:0x60]
    try:
        header = decrypt_pgd(header_buf, key, 0, header_mode, keyvault)
    except Exception:
        return None
    
    if len(header) < 0x20:
        return None
    
    data_size = int.from_bytes(header[0x14:0x18], "little")
    block_size = int.from_bytes(header[0x18:0x1C], "little")
    data_offset = int.from_bytes(header[0x1C:0x20], "little")
    
    if data_size <= 0 or data_size > len(pgd_data):
        return None
    if block_size <= 0 or block_size > 0x100000:
        return None
    if data_offset < 0x90 or data_offset >= len(pgd_data):
        return None
    remaining = len(pgd_data) - data_offset
    if block_size > remaining:
        return None
    
    return {
        "header_mode": header_mode,
        "data_size": data_size,
        "block_size": block_size,
        "data_offset": data_offset,
    }


def collect_binary_candidates(elf_data: bytes, center: int, window: int) -> list[bytes]:
    """Collect all 16-byte candidate keys around a position in the EBOOT."""
    start = max(0, center - window)
    end = min(len(elf_data), center + window)
    seen = set()
    candidates = []
    
    for stride in (1, 2, 4):
        for pos in range(start, end - 15, stride):
            chunk = elf_data[pos:pos + 16]
            if chunk in seen:
                continue
            seen.add(chunk)
            # Skip all-zero or nearly-uniform chunks
            if len(set(chunk)) <= 2:
                continue
            candidates.append(chunk)
    
    return candidates


def main() -> None:
    parser = argparse.ArgumentParser(description="Find PGD key for DATA4.DNS")
    parser.add_argument("--iso", default="pa-phkano.iso", help="Path to the game ISO")
    parser.add_argument("--data4", default=None, help="Path to already-extracted DATA4.DNS")
    parser.add_argument("--elf", default="PSP_GAME/SYSDIR/EBOOT.BIN.dec", help="Path to decrypted EBOOT ELF")
    parser.add_argument("--keyvault", default="tools/vendor/r-psp-decrypter-master/src/kirk_lib/kirk_engine.rs")
    parser.add_argument("--window", type=lambda x: int(x, 0), default=0x1000, help="Search window around DATA4 string ref")
    parser.add_argument("--out-dir", default="decrypted_attempts")
    parser.add_argument("--sample-size", type=lambda x: int(x, 0), default=0x100000)
    args = parser.parse_args()
    
    keyvault = parse_keyvault(Path(args.keyvault))
    
    # Step 1: Get DATA4.DNS
    if args.data4 and Path(args.data4).exists():
        pgd_data = Path(args.data4).read_bytes()
        print(f"Using existing DATA4.DNS: {args.data4} ({len(pgd_data)} bytes)")
    else:
        data4_path = Path(args.out_dir) / "DATA4.DNS"
        if data4_path.exists():
            pgd_data = data4_path.read_bytes()
            print(f"Using cached DATA4.DNS: {data4_path} ({len(pgd_data)} bytes)")
        else:
            print("Extracting DATA4.DNS from ISO...")
            extract_from_iso(Path(args.iso), "PSP_GAME/INSDIR/DATA4.DNS", data4_path)
            pgd_data = data4_path.read_bytes()
    
    sha256 = hashlib.sha256(pgd_data).hexdigest()
    print(f"DATA4.DNS SHA-256: {sha256}")
    print(f"DATA4.DNS size: {len(pgd_data)} bytes")
    print()
    
    # Step 2: Collect candidate keys
    all_candidates: list[tuple[str, bytes]] = []
    
    # 2a: Known DATA1/2/3 keys
    known_keys = {
        "DATA1_key": bytes.fromhex("cfa6f59f1285e9fc5d6f52cf494b731c"),
        "DATA2_key": bytes.fromhex("f0ba76a5c40cb46e4852dd6697aa08a2"),
        "DATA3_key": bytes.fromhex("c80302db947abce89f7e3b7b667a687d"),
    }
    for name, key in known_keys.items():
        all_candidates.append((name, key))
    
    # 2b: Common ASCII pattern keys
    ascii_keys = [
        "FTKNPSPGAMEDATA0",
        "FTKNPSPGAMEDATA4",
        "FTKN_GAMEDATA004",
        "PHOTOKANO_DATA04",
        "PHOTOKANO_DATA_4",
        "PHOTOKANODATA004",
        "ULJS00378DATA004",
        "ULJS00378_DATA04",
    ]
    for key_text in ascii_keys:
        all_candidates.append((f"ascii:{key_text}", key_text.encode("ascii")))
    
    # 2c: Scan decrypted EBOOT for binary candidates
    elf_path = Path(args.elf)
    if elf_path.exists():
        print(f"Scanning decrypted EBOOT: {elf_path}")
        elf_data = elf_path.read_bytes()
        
        # Find all DATA*.DNS string references
        needles = [
            b"DATA4.DNS",
            b"DATA4",
            b"disc0:/PSP_GAME/INSDIR/DATA4.DNS",
            b"disc0:/PSP_GAME/INSDIR/DATA4",
        ]
        
        centers = set()
        for needle in needles:
            pos = 0
            while True:
                pos = elf_data.find(needle, pos)
                if pos < 0:
                    break
                centers.add(pos)
                print(f"  Found '{needle.decode()}' at EBOOT offset 0x{pos:x}")
                pos += 1
        
        if not centers:
            # Fallback: look for DATA1.DNS and scan around all DNS references
            print("  DATA4 string not found in EBOOT, scanning around DATA1/2/3 refs...")
            for n in [b"DATA1.DNS", b"DATA2.DNS", b"DATA3.DNS", b"INSDIR"]:
                pos = 0
                while True:
                    pos = elf_data.find(n, pos)
                    if pos < 0:
                        break
                    centers.add(pos)
                    print(f"  Found '{n.decode()}' at EBOOT offset 0x{pos:x}")
                    pos += 1
        
        # Also find where known keys are in the EBOOT, and scan around those
        for name, key in known_keys.items():
            pos = 0
            while True:
                pos = elf_data.find(key, pos)
                if pos < 0:
                    break
                print(f"  Found {name} at EBOOT offset 0x{pos:x}")
                centers.add(pos)
                # The DATA4 key might be stored right after/near the other keys
                # Scan more aggressively around known key locations
                for near_pos in range(max(0, pos - 0x100), min(len(elf_data) - 15, pos + 0x100), 4):
                    chunk = elf_data[near_pos:near_pos + 16]
                    if len(set(chunk)) <= 2:
                        continue
                    all_candidates.append((f"near_{name}_0x{near_pos:x}", chunk))
                pos += 1
        
        for center in centers:
            binary_chunks = collect_binary_candidates(elf_data, center, args.window)
            print(f"  Collected {len(binary_chunks)} binary candidates around 0x{center:x}")
            for chunk in binary_chunks:
                all_candidates.append((f"bin_0x{center:x}:{chunk.hex()}", chunk))
    else:
        print(f"WARNING: Decrypted EBOOT not found at {elf_path}")
        print("Proceeding with known keys and ASCII guesses only...")
    
    # Deduplicate by key value
    seen_keys = set()
    unique_candidates = []
    for name, key in all_candidates:
        if len(key) == 16 and key not in seen_keys:
            seen_keys.add(key)
            unique_candidates.append((name, key))
    
    print(f"\nTesting {len(unique_candidates)} unique candidate keys...")
    
    # Step 3: Test all candidates
    hits = []
    for i, (name, key) in enumerate(unique_candidates):
        if i % 500 == 0 and i > 0:
            print(f"  Progress: {i}/{len(unique_candidates)}...")
        
        result = test_header_quick(pgd_data, key, keyvault)
        if result is not None:
            # Valid header! Now decrypt a sample to verify
            try:
                sample, meta = decrypt_pgd_stream(pgd_data, key, keyvault, args.sample_size)
                value, magic_hits = score(sample)
                hits.append((value, name, key, meta, magic_hits, sample))
                print(f"\n*** HIT! key_hex={key.hex()} name={name}")
                print(f"    mode={meta['header_mode']} data_size=0x{meta['data_size']:x} "
                      f"block_size=0x{meta['block_size']:x} data_offset=0x{meta['data_offset']:x}")
                print(f"    score={value} magic={magic_hits}")
                print(f"    first 64 bytes: {sample[:64].hex()}")
            except Exception as exc:
                print(f"\n  Partial hit (header ok, decrypt fail): {name} key={key.hex()} error={exc}")
    
    print(f"\n{'='*60}")
    print(f"Total hits: {len(hits)}")
    
    if hits:
        hits.sort(reverse=True, key=lambda x: x[0])
        best_value, best_name, best_key, best_meta, best_magic, best_sample = hits[0]
        
        print(f"\nBest key: {best_key.hex()}")
        print(f"Source: {best_name}")
        print(f"Score: {best_value}")
        print(f"Magic signatures: {best_magic}")
        print(f"Header mode: {best_meta['header_mode']}")
        print(f"Data size: {best_meta['data_size']} (0x{best_meta['data_size']:x})")
        print(f"Block size: {best_meta['block_size']} (0x{best_meta['block_size']:x})")
        print(f"Data offset: {best_meta['data_offset']} (0x{best_meta['data_offset']:x})")
        
        # Write full decrypted output for the best key
        print(f"\nDecrypting full DATA4 with best key...")
        out, meta = decrypt_pgd_stream(pgd_data, best_key, keyvault, 0)
        out_path = Path(args.out_dir) / "DATA4.full.bin"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(out)
        out_sha1 = hashlib.sha1(out).hexdigest()
        print(f"Wrote {out_path} ({len(out)} bytes)")
        print(f"Output SHA-1: {out_sha1}")
        
        # Print manifest line
        in_sha1 = hashlib.sha1(pgd_data).hexdigest()
        print(f"\nManifest line:")
        print(f"DATA4.DNS\t{best_key.hex()}\t{meta['header_mode']}\t{meta['data_offset']}\t"
              f"{meta['block_size']}\t{meta['data_size']}\t{in_sha1}\t{out_sha1}\t{out_path.as_posix()}")
    else:
        print("\nNo valid key found!")
        print("The key may not be stored in the EBOOT, or may require a different search strategy.")


if __name__ == "__main__":
    main()
