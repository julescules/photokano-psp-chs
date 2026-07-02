#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).parent))
from try_pgd_decrypt import decrypt_pgd_stream, parse_keyvault, score  # noqa: E402


AM_HASH_KEY3 = bytes.fromhex("e3 50 ed 1d 91 0a 1f d0 29 bb 1c 3e f3 40 77 fb")
DRM_DNAS_KEY1 = bytes.fromhex("ed e2 5d 2d bb f8 12 e5 3c 5c 59 32 fa e3 e2 43")
DRM_DNAS_KEY2 = bytes.fromhex("27 74 fb eb a4 a0 01 d7 02 56 9e 33 8c 19 57 83")


def aes_cbc_encrypt(data: bytes, key: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_cbc_decrypt(data: bytes, key: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def xor_bytes(a: bytes | bytearray, b: bytes | bytearray) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def xor_into(buf: bytearray, offset: int, key: bytes) -> None:
    for i, value in enumerate(key):
        buf[offset + i] ^= value


def get_mode_seed(mode_value: int) -> int:
    return 0x3A if mode_value == 2 else 0x38


def kirk_key(seed: int, keyvault: list[bytes]) -> bytes:
    if seed == 0x100:
        return bytes(16)
    return keyvault[seed]


def kirk_cmd4_in_place(buf: bytearray, size: int, seed: int, keyvault: list[bytes]) -> None:
    """KIRK CMD4/CMD5-style AES-CBC encrypt, preserving the 0x14-byte header area."""
    if size % 16:
        raise ValueError(f"CMD4 size must be 16-byte aligned, got 0x{size:x}")
    key = kirk_key(seed, keyvault)
    buf[0x14:0x14 + size] = aes_cbc_encrypt(bytes(buf[0x14:0x14 + size]), key)


def kirk_cmd7_data(data: bytes, seed: int, keyvault: list[bytes]) -> bytes:
    if len(data) % 16:
        raise ValueError(f"CMD7 size must be 16-byte aligned, got 0x{len(data):x}")
    return aes_cbc_decrypt(data, kirk_key(seed, keyvault))


def cmac_double(key: bytes) -> bytes:
    out = bytearray(16)
    carry_xor = 0x87 if (key[0] & 0x80) else 0
    for i in range(15):
        out[i] = ((key[i] << 1) & 0xFF) | (key[i + 1] >> 7)
    out[15] = ((key[15] << 1) & 0xFF) ^ carry_xor
    return bytes(out)


@dataclass
class BBMacCtx:
    mode: int = 0
    key: bytearray = field(default_factory=lambda: bytearray(16))
    pad: bytearray = field(default_factory=lambda: bytearray(16))
    pad_size: int = 0


def bbmac_init(ctx: BBMacCtx, enc_mode: int) -> None:
    ctx.mode = enc_mode
    ctx.key[:] = bytes(16)
    ctx.pad[:] = bytes(16)
    ctx.pad_size = 0


def bbmac_update(ctx: BBMacCtx, data: bytes, keyvault: list[bytes]) -> None:
    length = len(data)
    if ctx.pad_size > 0x10 or length < 0:
        raise ValueError("invalid BBMac context")
    if ctx.pad_size + length <= 0x10:
        ctx.pad[ctx.pad_size:ctx.pad_size + length] = data
        ctx.pad_size += length
        return

    seed = get_mode_seed(ctx.mode)
    scramble = bytearray(0x800 + 0x14)
    scramble[0x14:0x14 + ctx.pad_size] = ctx.pad[:ctx.pad_size]

    key_len = (ctx.pad_size + length) & 0x0F
    if key_len == 0:
        key_len = 0x10
    n_len = ctx.pad_size
    ctx.pad_size = key_len

    remaining = length - key_len
    ctx.pad[:key_len] = data[remaining:remaining + key_len]
    if key_len < 0x10:
        ctx.pad[key_len:] = bytes(0x10 - key_len)

    for value in data[:remaining]:
        if n_len == 0x800:
            xor_into(scramble, 0x14, bytes(ctx.key))
            kirk_cmd4_in_place(scramble, 0x800, seed, keyvault)
            ctx.key[:] = scramble[0x804:0x814]
            n_len = 0
        scramble[0x14 + n_len] = value
        n_len += 1

    if n_len > 0:
        xor_into(scramble, 0x14, bytes(ctx.key))
        kirk_cmd4_in_place(scramble, n_len, seed, keyvault)
        ctx.key[:] = scramble[n_len + 0x04:n_len + 0x14]


def bbmac_final(ctx: BBMacCtx, key: bytes | None, keyvault: list[bytes]) -> bytes:
    if ctx.pad_size > 0x10:
        raise ValueError("invalid BBMac pad size")

    seed = get_mode_seed(ctx.mode)
    scramble = bytearray(0x800 + 0x14)

    kirk_cmd4_in_place(scramble, 0x10, seed, keyvault)
    key_buf = cmac_double(bytes(scramble[0x14:0x24]))

    if ctx.pad_size < 0x10:
        key_buf = cmac_double(key_buf)
        ctx.pad[ctx.pad_size] = 0x80
        if ctx.pad_size + 1 < 0x10:
            ctx.pad[ctx.pad_size + 1:] = bytes(0x10 - ctx.pad_size - 1)

    ctx.pad[:] = xor_bytes(ctx.pad, key_buf)
    result = bytes(ctx.key)
    scramble[0x14:0x24] = ctx.pad
    xor_into(scramble, 0x14, result)
    kirk_cmd4_in_place(scramble, 0x10, seed, keyvault)
    result = bytes(scramble[0x14:0x24])
    result = xor_bytes(result, AM_HASH_KEY3)

    if ctx.mode == 2:
        scramble[0x14:0x24] = result
        kirk_cmd4_in_place(scramble, 0x10, 0x100, keyvault)
        kirk_cmd4_in_place(scramble, 0x10, seed, keyvault)
        result = bytes(scramble[0x14:0x24])

    if key is not None:
        result = xor_bytes(result, key)
        scramble[0x14:0x24] = result
        kirk_cmd4_in_place(scramble, 0x10, seed, keyvault)
        result = bytes(scramble[0x14:0x24])

    ctx.mode = 0
    ctx.key[:] = bytes(16)
    ctx.pad[:] = bytes(16)
    ctx.pad_size = 0
    return result


def decrypt_bbmac_key(key: bytes, seed: int, keyvault: list[bytes]) -> bytes:
    return kirk_cmd7_data(key, seed, keyvault)


def bbmac_final2(ctx: BBMacCtx, hash_value: bytes, key: bytes, keyvault: list[bytes]) -> bool:
    mode_value = ctx.mode
    result = bbmac_final(ctx, key, keyvault)
    expected = decrypt_bbmac_key(hash_value, 0x63, keyvault) if (mode_value & 0x3) == 0x3 else hash_value
    return expected == result


def get_key_from_bbmac(ctx: BBMacCtx, bbmac: bytes, keyvault: list[bytes]) -> bytes:
    mode_value = ctx.mode
    mac_key = bbmac_final(ctx, None, keyvault)
    dec_key = decrypt_bbmac_key(bbmac, 0x63, keyvault) if (mode_value & 0x3) == 0x3 else bbmac
    final_key = decrypt_bbmac_key(dec_key, get_mode_seed(mode_value), keyvault)
    return xor_bytes(mac_key, final_key)


def derive_edat_pgd_key(header: bytes, keyvault: list[bytes]) -> tuple[bytes, bool, int]:
    if len(header) < 0x90:
        raise ValueError("PGD header must be at least 0x90 bytes")
    data_buf = bytearray((len(header) + 0xF) & ~0xF)
    data_buf[:len(header)] = header

    key_index = data_buf[0x4]
    drm_type = data_buf[0x8]
    pgd_flag = 2
    if drm_type & 1:
        mac_mode = 1
        pgd_flag |= 4
        if key_index > 1:
            mac_mode = 3
            pgd_flag |= 8
    else:
        mac_mode = 2

    if pgd_flag & 2:
        dnas_key = DRM_DNAS_KEY1
    elif pgd_flag & 1:
        dnas_key = DRM_DNAS_KEY2
    else:
        raise ValueError("No fixed DNAS key selected")

    mac_key80 = bytes(data_buf[0x80:0x90])
    mac_key70 = bytes(data_buf[0x70:0x80])

    ctx = BBMacCtx()
    bbmac_init(ctx, mac_mode)
    bbmac_update(ctx, bytes(data_buf[:0x80]), keyvault)
    mac80_ok = bbmac_final2(ctx, mac_key80, dnas_key, keyvault)

    bbmac_init(ctx, mac_mode)
    bbmac_update(ctx, bytes(data_buf[:0x70]), keyvault)
    return get_key_from_bbmac(ctx, mac_key70, keyvault), mac80_ok, mac_mode


def main() -> None:
    parser = argparse.ArgumentParser(description="Decrypt DATA4.DNS using the EDAT-derived PGD key path.")
    parser.add_argument("data4")
    parser.add_argument("-o", "--out", default="decrypted_attempts/DATA4.edat.full.bin")
    parser.add_argument("--keyvault", default="tools/vendor/r-psp-decrypter-master/src/kirk_lib/kirk_engine.rs")
    parser.add_argument("--sample-size", type=lambda x: int(x, 0), default=0x200000)
    args = parser.parse_args()

    src = Path(args.data4)
    data = src.read_bytes()
    keyvault = parse_keyvault(Path(args.keyvault))

    if not data.startswith(b"\x00PGD"):
        raise SystemExit(f"{src} does not start with PGD magic")

    key, mac80_ok, mac_mode = derive_edat_pgd_key(data[:0x90], keyvault)
    print(f"DATA4 SHA-1: {hashlib.sha1(data).hexdigest()}")
    print(f"EDAT-derived key: {key.hex()}")
    print(f"EDAT mac_mode={mac_mode} mac80_ok={mac80_ok}")

    sample, meta = decrypt_pgd_stream(data, key, keyvault, args.sample_size)
    value, magic_hits = score(sample)
    print(
        f"PGD header: mode={meta['header_mode']} data_size=0x{meta['data_size']:x} "
        f"block_size=0x{meta['block_size']:x} data_offset=0x{meta['data_offset']:x}"
    )
    print(f"sample score={value} magic={magic_hits}")
    print(f"first 64 bytes: {sample[:64].hex(' ')}")
    print("ascii:", "".join(chr(b) if 32 <= b < 127 else "." for b in sample[:64]))

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out, meta = decrypt_pgd_stream(data, key, keyvault, 0)
    out_path.write_bytes(out)
    print(f"wrote {out_path} size={len(out)} sha1={hashlib.sha1(out).hexdigest()}")


if __name__ == "__main__":
    main()
