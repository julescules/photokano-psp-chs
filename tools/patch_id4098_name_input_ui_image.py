#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


PIXEL_OFFSET = 0x80
WIDTH = 512
HEIGHT = 256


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
    raw = data[start : start + 256 * 4]
    if len(raw) != 1024:
        raise SystemExit("8bpp palette is truncated")
    return [tuple(raw[index * 4 : index * 4 + 4]) for index in range(256)]


def render_preview(
    indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    height: int,
    out: Path,
    background: tuple[int, int, int, int],
) -> None:
    image = Image.new("RGBA", (width, height))
    image.putdata([palette[index] for index in indices])
    preview = Image.alpha_composite(Image.new("RGBA", (width, height), background), image)
    out.parent.mkdir(parents=True, exist_ok=True)
    preview.save(out)


def fill_rect(indices: list[int], width: int, x0: int, y0: int, x1: int, y1: int, value: int) -> None:
    for y in range(max(0, y0), min(HEIGHT, y1)):
        row = y * width
        for x in range(max(0, x0), min(width, x1)):
            indices[row + x] = value


def restore_region_from_original(
    original_indices: list[int],
    patched_indices: list[int],
    width: int,
    height: int,
    rect: tuple[int, int, int, int],
) -> int:
    """Copy original non-text UI art back after Chinese text rendering."""

    x0, y0, x1, y1 = rect
    x0 = max(0, x0)
    y0 = max(0, y0)
    x1 = min(width, x1)
    y1 = min(height, y1)
    changed = 0
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            pos = row + x
            new = original_indices[pos]
            if patched_indices[pos] != new:
                patched_indices[pos] = new
                changed += 1
    return changed


def is_dark_pink_text(color: tuple[int, int, int, int]) -> bool:
    r, g, b, a = color
    if a <= 0:
        return False
    return r < 245 and g < 180 and b > 95 and b < 215


def is_pink_button_background(color: tuple[int, int, int, int]) -> bool:
    r, g, b, a = color
    if a <= 0:
        return True
    return r >= 245 and g >= 170 and b >= 185


def is_pink_label_pixel(color: tuple[int, int, int, int]) -> bool:
    r, g, b, a = color
    if a <= 0 or is_pink_button_background(color):
        return False
    return r >= 150 and g < 205 and 90 < b < 220 and (r - g > 35 or b - g > 15)


def clear_button_label(
    original_indices: list[int],
    patched_indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    rect: tuple[int, int, int, int],
) -> int:
    x0, y0, x1, y1 = rect
    candidates: list[int] = []
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            index = original_indices[row + x]
            if is_pink_button_background(palette[index]):
                candidates.append(index)
    fill = Counter(candidates).most_common(1)[0][0]
    changed = 0
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            pos = row + x
            if not is_pink_label_pixel(palette[original_indices[pos]]):
                continue
            replacement = fill
            for distance in range(1, max(x - x0, x1 - x) + 1):
                left = x - distance
                right = x + distance
                if left >= x0:
                    left_index = original_indices[row + left]
                    if is_pink_button_background(palette[left_index]):
                        replacement = left_index
                        break
                if right < x1:
                    right_index = original_indices[row + right]
                    if is_pink_button_background(palette[right_index]):
                        replacement = right_index
                        break
            if patched_indices[pos] != replacement:
                patched_indices[pos] = replacement
                changed += 1
    return changed


def redraw_pink_button_interior(
    original_indices: list[int],
    patched_indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    height: int,
    rect: tuple[int, int, int, int],
) -> int:
    """Repaint only the inside of one rounded pink button.

    This removes the baked Japanese label and its light anti-aliased fringe
    without drawing a rectangular patch over the original rounded frame.
    """

    x0, y0, x1, y1 = rect
    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((x0 + 1, y0 + 1, x1 - 2, y1 - 2), radius=8, fill=255)

    row_fill: dict[int, int] = {}
    fallback_candidates: list[int] = []
    for y in range(y0, y1):
        candidates: list[int] = []
        row = y * width
        for x in range(x0, x1):
            index = original_indices[row + x]
            if is_pink_button_background(palette[index]):
                candidates.append(index)
                fallback_candidates.append(index)
        if candidates:
            row_fill[y] = Counter(candidates).most_common(1)[0][0]
    fallback = Counter(fallback_candidates).most_common(1)[0][0]

    changed = 0
    for y in range(y0, y1):
        row = y * width
        fill = row_fill.get(y, fallback)
        for x in range(x0, x1):
            if mask.getpixel((x, y)) <= 0:
                continue
            pos = row + x
            if patched_indices[pos] != fill:
                patched_indices[pos] = fill
                changed += 1
    return changed


def draw_text_to_indices(
    indices: list[int],
    width: int,
    height: int,
    font: ImageFont.FreeTypeFont,
    placements: list[tuple[int, int, str]],
    alpha_to_index: list[tuple[int, int]],
    stroke_width: int = 0,
) -> int:
    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    for x, y, text in placements:
        draw.text((x, y), text, font=font, fill=255, stroke_width=stroke_width, stroke_fill=255)

    changed = 0
    for i, alpha in enumerate(mask.getdata()):
        if alpha <= 0:
            continue
        for threshold, palette_index in alpha_to_index:
            if alpha >= threshold:
                if indices[i] != palette_index:
                    indices[i] = palette_index
                    changed += 1
                break
    return changed


def centered_button_placements(
    font: ImageFont.FreeTypeFont,
    labels: list[tuple[int, int, int, int, str]],
) -> list[tuple[int, int, str]]:
    scratch = ImageDraw.Draw(Image.new("L", (1, 1), 0))
    out: list[tuple[int, int, str]] = []
    for x0, y0, x1, y1, text in labels:
        bbox = scratch.textbbox((0, 0), text, font=font)
        tw = bbox[2] - bbox[0]
        th = bbox[3] - bbox[1]
        x = x0 + (x1 - x0 - tw) // 2
        y = y0 + (y1 - y0 - th) // 2 - 1
        out.append((x, y, text))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch id4098 name-input UI labels into Simplified Chinese.")
    parser.add_argument("--source", type=Path, default=Path("extracted_samples/gscfile_full_dec/id4098.dec.bin"))
    parser.add_argument("--out", type=Path, default=Path("localization_assets/builds/full_final_candidate/ui/id4098.dec.bin"))
    parser.add_argument("--preview", type=Path, default=Path("localization_assets/working/id4098_name_input_ui_cn_preview.png"))
    parser.add_argument(
        "--preview-black",
        type=Path,
        default=Path("localization_assets/working/id4098_name_input_ui_cn_preview_black.png"),
    )
    parser.add_argument("--manifest", type=Path, default=Path("localization_assets/working/id4098_name_input_ui_image_manifest.json"))
    parser.add_argument("--font-medium", type=Path, default=Path("C:/Windows/Fonts/Noto Sans SC Medium (TrueType).otf"))
    parser.add_argument("--font-bold", type=Path, default=Path("C:/Windows/Fonts/Noto Sans SC Bold (TrueType).otf"))
    args = parser.parse_args()

    original = args.source.read_bytes()
    if not original.startswith(b"MIG.00.1PSP"):
        raise SystemExit("source is not a PSP GIM/MIG file")
    image_format = int.from_bytes(original[0x44:0x48], "little")
    width = int.from_bytes(original[0x48:0x4A], "little")
    height = int.from_bytes(original[0x4A:0x4C], "little")
    if image_format != 5 or (width, height) != (WIDTH, HEIGHT):
        raise SystemExit(f"unexpected id4098 format/dimensions: format={image_format} {width}x{height}")

    palette = parse_palette(original)
    original_indices = list(original[PIXEL_OFFSET : PIXEL_OFFSET + width * height])
    patched_indices = list(original_indices)

    transparent = 238
    button_rects = [
        (4, 3, 74, 21),
        (4, 28, 74, 46),
        (4, 53, 74, 71),
        (4, 78, 74, 96),
        (4, 103, 74, 121),
    ]
    redrawn_button_pixels = sum(
        redraw_pink_button_interior(original_indices, patched_indices, palette, width, height, rect)
        for rect in button_rects
    )

    # White prompt/list text lives on transparent pixels; clear the old Japanese
    # glyph rectangles only, preserving arrows, controller icons, numbers, and panels.
    clear_regions = [
        (102, 18, 292, 31),
        (102, 32, 292, 45),
        (70, 86, 305, 119),
        (70, 119, 305, 190),
    ]
    for region in clear_regions:
        fill_rect(patched_indices, width, *region, transparent)

    button_font = ImageFont.truetype(str(args.font_medium), 12)
    prompt_font = ImageFont.truetype(str(args.font_medium), 11)
    list_font = ImageFont.truetype(str(args.font_medium), 14)

    button_placements = centered_button_placements(
        button_font,
        [
            (4, 3, 74, 21, "汉字"),
            (4, 28, 74, 46, "平假名"),
            (4, 53, 74, 71, "片假名"),
            (4, 78, 74, 96, "英数符号"),
            (4, 103, 74, 121, "履历"),
        ],
    )
    button_placements = [
        (x, y - 3 if text in {"英数符号", "履历"} else y - 1, text)
        for x, y, text in button_placements
    ]
    pink_pixels = draw_text_to_indices(
        patched_indices,
        width,
        height,
        button_font,
        button_placements,
        [(220, 57), (175, 68), (130, 86), (90, 96), (45, 142), (12, 167)],
    )

    white_pixels = draw_text_to_indices(
        patched_indices,
        width,
        height,
        prompt_font,
        [
            (102, 18, "请输入名字。"),
            (102, 32, "请选择性格。"),
            (76, 103, "可从履历选择名字"),
        ],
        [(220, 255), (180, 254), (140, 253), (100, 250), (60, 247), (20, 243), (8, 240)],
    )
    white_pixels += draw_text_to_indices(
        patched_indices,
        width,
        height,
        list_font,
        [
            (76, 122, "认真  感性"),
            (76, 138, "运动  会话  达人"),
            (76, 154, "美食  健谈"),
            (76, 170, "色色  爱玩  爱运动"),
        ],
        [(220, 255), (180, 254), (140, 253), (100, 250), (60, 247), (20, 243), (8, 240)],
    )
    restored_icon_pixels = sum(
        restore_region_from_original(original_indices, patched_indices, width, height, rect)
        for rect in [
            (76, 0, 306, 18),
            (76, 18, 102, 96),
            (102, 45, 306, 86),
            (306, 0, 512, 160),
            (360, 160, 512, 194),
        ]
    )

    patched = bytearray(original)
    patched[PIXEL_OFFSET : PIXEL_OFFSET + width * height] = bytes(patched_indices)
    if len(patched) != len(original):
        raise SystemExit("patched size changed")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(patched)
    render_preview(patched_indices, palette, width, height, args.preview, (255, 255, 255, 255))
    render_preview(patched_indices, palette, width, height, args.preview_black, (0, 0, 0, 255))

    changed_pixels = sum(1 for a, b in zip(original_indices, patched_indices) if a != b)
    changed_bytes = sum(1 for a, b in zip(original, patched) if a != b)
    manifest = {
        "schema": "photokano-id4098-name-input-ui-image-patch-v1",
        "status": "PASS_STATIC_IMAGE_PATCH_PENDING_DATA1_INJECTION",
        "source": str(args.source),
        "out": str(args.out),
        "preview": str(args.preview),
        "preview_black": str(args.preview_black),
        "font_medium": str(args.font_medium),
        "font_bold": str(args.font_bold),
        "width": width,
        "height": height,
        "format": "8bpp indexed GIM/MIG",
        "palette_preserved": True,
        "size_preserved": len(patched) == len(original),
        "source_sha256": sha256_bytes(original),
        "out_sha256": sha256_bytes(bytes(patched)),
        "changed_pixels": changed_pixels,
        "changed_bytes": changed_bytes,
        "drawn_pixels": {
            "pink": pink_pixels,
            "white": white_pixels,
            "redrawn_button_background": redrawn_button_pixels,
            "restored_icons": restored_icon_pixels,
        },
        "translation": {
            "漢字": "汉字",
            "ひらがな": "平假名",
            "カタカナ": "片假名",
            "英数記号": "英数符号",
            "履歴": "履历",
            "あなたの名前を入力してください。": "请输入你的名字。",
            "あなたの性格を選んでください。": "请选择你的性格。",
            "履歴から名前を選択できます": "可从履历选择名字",
            "真面目": "认真",
            "センチメンタル": "感性",
            "スポーツ": "运动",
            "会話": "会话",
            "マスター": "达人",
            "グルメ": "美食",
            "おしゃべり": "健谈",
            "エッチ": "色色",
            "遊び好き": "爱玩",
            "運動好き": "爱运动",
        },
        "layout_notes": "Baked text rectangles are translated first, then arrows, controller icons, number row, panels, and input field gradients are restored from the original image as a top non-text layer.",
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    print(f"wrote {args.preview}")
    print(f"wrote {args.preview_black}")
    print(f"wrote {args.manifest}")
    print(f"changed_pixels={changed_pixels} changed_bytes={changed_bytes}")


if __name__ == "__main__":
    main()
