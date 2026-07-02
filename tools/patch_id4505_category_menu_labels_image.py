#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


PIXEL_OFFSET = 0x80


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def find_chunk(data: bytes, chunk_type: int) -> int:
    pos = 0x10
    while pos + 0x10 <= len(data):
        current_type = int.from_bytes(data[pos : pos + 2], "little")
        next_size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        if current_type == chunk_type:
            return pos
        if current_type in (2, 3) and next_size >= 0x20:
            nested = pos + 0x10
            nested_end = pos + next_size
            while nested + 0x10 <= nested_end:
                nested_type = int.from_bytes(data[nested : nested + 2], "little")
                nested_size = int.from_bytes(data[nested + 4 : nested + 8], "little")
                if nested_type == chunk_type:
                    return nested
                if nested_type == 3 and nested_size >= 0x20:
                    inner = nested + 0x10
                    inner_end = nested + nested_size
                    while inner + 0x10 <= inner_end:
                        inner_type = int.from_bytes(data[inner : inner + 2], "little")
                        inner_size = int.from_bytes(data[inner + 4 : inner + 8], "little")
                        if inner_type == chunk_type:
                            return inner
                        if inner_size < 0x10:
                            break
                        inner += inner_size
                if nested_size < 0x10:
                    break
                nested += nested_size
        if next_size < 0x10:
            break
        pos += next_size
    raise SystemExit(f"GIM chunk type {chunk_type:#x} not found")


def parse_palette(data: bytes) -> list[tuple[int, int, int, int]]:
    chunk = find_chunk(data, 0x05)
    relative_data_offset = int.from_bytes(data[chunk + 0x2C : chunk + 0x30], "little")
    start = chunk + 0x10 + relative_data_offset
    raw = data[start : start + 16 * 4]
    if len(raw) != 64:
        raise SystemExit("4bpp palette is truncated")
    return [tuple(raw[index * 4 : index * 4 + 4]) for index in range(16)]


def unpack_indices(data: bytes, width: int, height: int) -> list[int]:
    raw = data[PIXEL_OFFSET : PIXEL_OFFSET + (width * height + 1) // 2]
    if len(raw) != (width * height + 1) // 2:
        raise SystemExit("pixel payload is truncated")
    indices: list[int] = []
    for value in raw:
        indices.extend((value & 0x0F, value >> 4))
    return indices[: width * height]


def pack_indices(indices: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(indices), 2):
        lo = indices[i] & 0x0F
        hi = indices[i + 1] & 0x0F if i + 1 < len(indices) else 0
        out.append(lo | (hi << 4))
    return bytes(out)


def render_preview(indices: list[int], palette: list[tuple[int, int, int, int]], width: int, height: int, out: Path) -> None:
    image = Image.new("RGBA", (width, height))
    image.putdata([palette[index] for index in indices])
    white = Image.new("RGBA", (width, height), (255, 255, 255, 255))
    preview = Image.alpha_composite(white, image)
    out.parent.mkdir(parents=True, exist_ok=True)
    preview.save(out)


def draw_text(indices: list[int], width: int, height: int, font: ImageFont.FreeTypeFont) -> int:
    columns = [
        [
            "快门机会",
            "全部",
            "拍照环节",
            "剧情",
            "自由",
            "放学约会",
            "辰石",
            "深角友惠",
            "果音",
            "大谷桃子",
        ],
        [
            "全员",
            "新见遥佳",
            "室户亚岐",
            "早仓舞衣",
            "实原冰里",
            "间咲乃乃佳",
            "柚之木梨奈",
            "相机",
            "保存",
            "读取",
        ],
        [
            "从头开始",
            "继续游戏",
            "设置",
            "相册",
            "自由拍照",
            "剧情回想",
            "音乐",
            "下载",
            "安装",
            "节奏拍照",
        ],
        [
            "附加",
            "系统",
            "相机",
            "相机",
            "前往学园祭",
            "照片数据",
            "状态",
            "服装",
            "地点",
            "确定",
        ],
        [
            "设置",
            "睡觉",
            "回家",
            "提示",
            "标题",
            "其他",
            "图库",
            "特别",
            "选项",
            "系统",
        ],
    ]
    xs = [4, 104, 204, 304, 404]
    ys = [2, 27, 52, 77, 102, 127, 152, 177, 202, 227]
    cell_w = 92
    cell_h = 18
    scratch = ImageDraw.Draw(Image.new("L", (1, 1), 0))
    placements = []
    # Runtime feedback 2026-06-29:
    # Columns 1 and 5 are reused by in-game long pink buttons.  Align those
    # labels to source-slot centers that match runtime screenshots rather than
    # a uniform cell center; the original atlas has per-row optical offsets.
    column_dx = [0, 0, -30, -38, -30]
    original_center_offsets = {
        0: [
            (-6.0, 0.5),
            (-7.5, -0.5),
            (-5.5, -2.5),
            (-4.0, -2.5),
            (-5.0, -3.0),
            (-6.0, -4.0),
            (-6.5, -4.5),
            (-6.0, -5.0),
            (-7.0, -5.5),
            (-7.0, -6.0),
        ],
        1: [
            (-22.0, 0.5),
            (-13.0, -0.5),
            (-7.0, -1.0),
            (-25.0, -2.5),
            (-10.0, -3.5),
            (-13.0, -4.0),
            (-16.0, -4.5),
            (4.0, -4.5),
            (4.0, -5.0),
            (4.5, -5.5),
        ],
        4: [
            (-28.5, 0.0),
            (-38.0, 0.0),
            (-38.0, -0.5),
            (-32.5, -2.5),
            (-30.5, -3.5),
            (-34.5, -4.0),
            (-26.5, -5.5),
            (-27.0, -5.0),
            (-27.5, -5.5),
            (-30.5, -5.0),
        ],
    }
    for col_index, (x, dx, col) in enumerate(zip(xs, column_dx, columns, strict=True)):
        for row_index, (y, text) in enumerate(zip(ys, col, strict=True)):
            bbox = scratch.textbbox((0, 0), text, font=font)
            tw = bbox[2] - bbox[0]
            th = bbox[3] - bbox[1]
            dy = 0
            if col_index == 2 and text == "安装":
                dy = -2
            elif col_index == 3 and text == "系统" and row_index == 1:
                dx -= 5
                dy = -8
            elif col_index == 3 and text in {"相机"} and row_index in {2, 3}:
                dy = -2
            elif col_index == 4 and text == "系统" and row_index == 9:
                dx -= 5
                dy = -4
            if col_index in original_center_offsets and not (col_index == 4 and text == "系统" and row_index == 9):
                center_dx, center_dy = original_center_offsets[col_index][row_index]
                target_cx = x + cell_w / 2 + center_dx
                target_cy = y + cell_h / 2 + center_dy
                placements.append(
                    (
                        round(target_cx - tw / 2 - bbox[0]),
                        round(target_cy - th / 2 - bbox[1]),
                        text,
                    )
                )
            else:
                placements.append(
                    (x + dx + (cell_w - tw) // 2 - bbox[0], y + dy + (cell_h - th) // 2 - bbox[1], text)
                )

    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    for x, y, text in placements:
        draw.text((x, y), text, font=font, fill=255)

    changed = 0
    for i, alpha in enumerate(mask.getdata()):
        old = indices[i]
        new = 0
        if alpha >= 238:
            new = 15
        elif alpha >= 221:
            new = 14
        elif alpha >= 204:
            new = 13
        elif alpha >= 187:
            new = 12
        elif alpha >= 170:
            new = 11
        elif alpha >= 153:
            new = 10
        elif alpha >= 136:
            new = 9
        elif alpha >= 119:
            new = 8
        elif alpha >= 102:
            new = 6
        elif alpha >= 68:
            new = 4
        elif alpha >= 34:
            new = 2
        if new != old:
            indices[i] = new
            changed += 1
    return changed


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch id4505 category/menu labels into Simplified Chinese.")
    parser.add_argument("--source", type=Path, default=Path("extracted_samples/gscfile_full_dec/id4505.dec.bin"))
    parser.add_argument("--out", type=Path, default=Path("localization_assets/builds/full_final_candidate/ui/id4505.dec.bin"))
    parser.add_argument("--preview", type=Path, default=Path("localization_assets/working/id4505_category_menu_labels_cn_preview.png"))
    parser.add_argument("--manifest", type=Path, default=Path("localization_assets/working/id4505_category_menu_labels_image_manifest.json"))
    parser.add_argument("--font", type=Path, default=Path("C:/Windows/Fonts/Noto Sans SC Medium (TrueType).otf"))
    args = parser.parse_args()

    original = args.source.read_bytes()
    if not original.startswith(b"MIG.00.1PSP"):
        raise SystemExit("source is not a PSP GIM/MIG file")
    image_format = int.from_bytes(original[0x44:0x48], "little")
    width = int.from_bytes(original[0x48:0x4A], "little")
    height = int.from_bytes(original[0x4A:0x4C], "little")
    if image_format != 4 or (width, height) != (512, 256):
        raise SystemExit(f"unexpected id4505 format/dimensions: format={image_format} {width}x{height}")
    palette = parse_palette(original)
    original_indices = unpack_indices(original, width, height)
    patched_indices = [0] * (width * height)
    font = ImageFont.truetype(str(args.font), 11)
    drawn_pixels = draw_text(patched_indices, width, height, font)

    packed = pack_indices(patched_indices)
    patched = bytearray(original)
    patched[PIXEL_OFFSET : PIXEL_OFFSET + len(packed)] = packed
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(patched)
    render_preview(patched_indices, palette, width, height, args.preview)

    changed_pixels = sum(1 for a, b in zip(original_indices, patched_indices) if a != b)
    changed_bytes = sum(1 for a, b in zip(original, patched) if a != b)
    manifest = {
        "schema": "photokano-id4505-category-menu-labels-image-patch-v1",
        "status": "PASS_STATIC_IMAGE_PATCH_PENDING_DATA1_INJECTION",
        "source": str(args.source),
        "out": str(args.out),
        "preview": str(args.preview),
        "font": str(args.font),
        "width": width,
        "height": height,
        "format": "4bpp indexed GIM/MIG",
        "palette_preserved": True,
        "size_preserved": len(patched) == len(original),
        "source_sha256": sha256_bytes(original),
        "out_sha256": sha256_bytes(bytes(patched)),
        "changed_pixels": changed_pixels,
        "changed_bytes": changed_bytes,
        "drawn_pixels": drawn_pixels,
        "translation_notes": "Character names follow the project terminology table; menu terms mirror id4055 where applicable. 2026-06-28C: menu/button columns 3-5 shifted 18px left after runtime screenshots showed labels clipped on the right side of the pink buttons. 2026-06-28G: settings-page 系统 uses the original システム slot alignment, nudged to the source slot's top-left without changing the button art.",
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    print(f"wrote {args.preview}")
    print(f"wrote {args.manifest}")
    print(f"changed_pixels={changed_pixels} changed_bytes={changed_bytes}")


if __name__ == "__main__":
    main()
