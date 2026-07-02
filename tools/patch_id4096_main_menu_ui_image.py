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


def render_raw_index_preview(indices: list[int], width: int, height: int, out: Path) -> None:
    image = Image.frombytes("L", (width, height), bytes(indices))
    out.parent.mkdir(parents=True, exist_ok=True)
    image.save(out)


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


def draw_pink_button(indices: list[int], width: int, height: int, rect: tuple[int, int, int, int]) -> None:
    x0, y0, x1, y1 = rect
    fill_rect(indices, width, x0, y0, x1, y1, 236)
    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((x0, y0, x1 - 1, y1 - 1), radius=10, fill=255)
    draw.rounded_rectangle((x0 + 1, y0 + 1, x1 - 2, y1 - 2), radius=9, outline=190, width=1)
    draw.rounded_rectangle((x0 + 2, y0 + 2, x1 - 3, y1 - 3), radius=8, outline=130, width=1)

    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            alpha = mask.getpixel((x, y))
            if alpha >= 240:
                indices[row + x] = 166
            elif alpha >= 170:
                indices[row + x] = 190
            elif alpha >= 90:
                indices[row + x] = 108
            elif alpha >= 20:
                indices[row + x] = 63


def clear_unused_brown_region(
    indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    rect: tuple[int, int, int, int],
    transparent_index: int,
) -> int:
    """Clear the opaque brown atlas padding that is not part of visible UI art."""
    x0, y0, x1, y1 = rect
    changed = 0
    for y in range(max(0, y0), min(HEIGHT, y1)):
        row = y * width
        for x in range(max(0, x0), min(width, x1)):
            index = indices[row + x]
            r, g, b, a = palette[index]
            if a and r > 80 and r < 170 and g > 40 and g < 120 and b < 60:
                if index != transparent_index:
                    indices[row + x] = transparent_index
                    changed += 1
    return changed


def is_dark_pink_text(color: tuple[int, int, int, int]) -> bool:
    r, g, b, a = color
    if a <= 0:
        return False
    return r < 245 and g < 185 and b > 90 and b < 220


def clear_button_text_pixels(
    original_indices: list[int],
    patched_indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    rect: tuple[int, int, int, int],
) -> None:
    x0, y0, x1, y1 = rect
    background_candidates: list[int] = []
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            index = original_indices[row + x]
            if not is_dark_pink_text(palette[index]):
                background_candidates.append(index)
    fill = Counter(background_candidates).most_common(1)[0][0]
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            if is_dark_pink_text(palette[original_indices[row + x]]):
                patched_indices[row + x] = fill


def clear_magenta_text_only(
    original_indices: list[int],
    patched_indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    rect: tuple[int, int, int, int],
) -> int:
    """Clear Japanese text pixels inside a button while preserving the button art."""
    x0, y0, x1, y1 = rect
    text_pixels: set[tuple[int, int]] = {
        (x, y)
        for y in range(y0, y1)
        for x in range(x0, x1)
        if is_dark_pink_text(palette[original_indices[y * width + x]])
    }
    # Include a one-pixel halo around the detected glyphs.  The original atlas
    # uses antialias pixels around kana; without this halo, faint old Japanese
    # dots remain after the Chinese text is drawn.
    clear_pixels: set[tuple[int, int]] = set(text_pixels)
    for px, py in text_pixels:
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                x = px + dx
                y = py + dy
                if x0 <= x < x1 and y0 <= y < y1:
                    clear_pixels.add((x, y))

    background_candidates: list[int] = [
        original_indices[y * width + x]
        for y in range(y0, y1)
        for x in range(x0, x1)
        if (x, y) not in clear_pixels
        and not is_dark_pink_text(palette[original_indices[y * width + x]])
    ]
    fallback_fill = Counter(background_candidates).most_common(1)[0][0]

    def local_fill_for(px: int, py: int) -> int:
        """Use nearby original button pixels so cleared glyphs do not leave a flat-color ghost."""
        for radius in (2, 4, 6, 9, 12, 16):
            candidates: list[int] = []
            # Prefer same-row neighbors first; this keeps the original horizontal
            # gradients and button highlights.
            for dx in range(-radius, radius + 1):
                if dx == 0:
                    continue
                x = px + dx
                if x0 <= x < x1:
                    index = original_indices[py * width + x]
                    if (x, py) not in clear_pixels and not is_dark_pink_text(palette[index]):
                        candidates.append(index)
            if candidates:
                return Counter(candidates).most_common(1)[0][0]

            for yy in range(max(y0, py - radius), min(y1, py + radius + 1)):
                row = yy * width
                for xx in range(max(x0, px - radius), min(x1, px + radius + 1)):
                    index = original_indices[row + xx]
                    if (xx, yy) not in clear_pixels and not is_dark_pink_text(palette[index]):
                        candidates.append(index)
            if candidates:
                return Counter(candidates).most_common(1)[0][0]
        return fallback_fill

    changed = 0
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            if (x, y) in clear_pixels:
                fill = local_fill_for(x, y)
                if patched_indices[row + x] != fill:
                    patched_indices[row + x] = fill
                    changed += 1
    return changed


def fill_label_area_with_mode_background(
    original_indices: list[int],
    patched_indices: list[int],
    palette: list[tuple[int, int, int, int]],
    width: int,
    rect: tuple[int, int, int, int],
) -> int:
    """Clear a button label area without redrawing the button frame."""
    x0, y0, x1, y1 = rect
    candidates: list[int] = []
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            index = original_indices[row + x]
            r, g, b, a = palette[index]
            if a <= 0:
                continue
            if is_dark_pink_text(palette[index]):
                continue
            # Keep the inner clear area from being filled with the dark outline
            # or semi-transparent edge colors.
            if r < 220 or g < 130 or b < 140:
                continue
            candidates.append(index)
    if not candidates:
        candidates = [
            original_indices[y * width + x]
            for y in range(y0, y1)
            for x in range(x0, x1)
        ]
    fill = Counter(candidates).most_common(1)[0][0]
    changed = 0
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            i = row + x
            if patched_indices[i] != fill:
                patched_indices[i] = fill
                changed += 1
    return changed


def draw_mask(
    indices: list[int],
    width: int,
    height: int,
    font: ImageFont.FreeTypeFont,
    placements: list[tuple[int, int, str]],
    alpha_to_index: list[tuple[int, int]],
    stroke_width: int = 0,
    crisp_threshold: int | None = None,
) -> int:
    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    for x, y, text in placements:
        draw.text((x, y), text, font=font, fill=255, stroke_width=stroke_width, stroke_fill=255)

    changed = 0
    for i, alpha in enumerate(mask.getdata()):
        if alpha <= 0:
            continue
        if crisp_threshold is not None and alpha < crisp_threshold:
            continue
        for threshold, palette_index in alpha_to_index:
            if alpha >= threshold:
                if indices[i] != palette_index:
                    indices[i] = palette_index
                    changed += 1
                break
    return changed


def centered_placements(font: ImageFont.FreeTypeFont, labels: list[tuple[int, int, int, int, str]]) -> list[tuple[int, int, str]]:
    scratch = ImageDraw.Draw(Image.new("L", (1, 1), 0))
    out: list[tuple[int, int, str]] = []
    for x0, y0, x1, y1, text in labels:
        bbox = scratch.textbbox((0, 0), text, font=font)
        tw = bbox[2] - bbox[0]
        th = bbox[3] - bbox[1]
        x = x0 + (x1 - x0 - tw) // 2 - bbox[0]
        y = y0 + (y1 - y0 - th) // 2 - bbox[1]
        out.append((x, y, text))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch id4096 menu UI labels into Simplified Chinese.")
    parser.add_argument("--source", type=Path, default=Path("extracted_samples/gscfile_full_dec/id4096.dec.bin"))
    parser.add_argument("--out", type=Path, default=Path("localization_assets/builds/full_final_candidate/ui/id4096.dec.bin"))
    parser.add_argument("--preview", type=Path, default=Path("localization_assets/working/id4096_main_menu_ui_cn_preview.png"))
    parser.add_argument(
        "--preview-black",
        type=Path,
        default=Path("localization_assets/working/id4096_main_menu_ui_cn_preview_black.png"),
    )
    parser.add_argument(
        "--raw-preview",
        type=Path,
        default=Path("localization_assets/working/id4096_main_menu_ui_cn_raw_preview.png"),
    )
    parser.add_argument("--manifest", type=Path, default=Path("localization_assets/working/id4096_main_menu_ui_image_manifest.json"))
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
        raise SystemExit(f"unexpected id4096 format/dimensions: format={image_format} {width}x{height}")

    palette = parse_palette(original)
    original_indices = list(original[PIXEL_OFFSET : PIXEL_OFFSET + width * height])
    patched_indices = list(original_indices)

    transparent = 236
    # Do not repaint the rounded button frame and do not fill the whole label
    # strip.  Filling rectangular strips changes the original rounded-button
    # art and creates an obvious "box inside a box" artifact.  Clear only the
    # baked Japanese glyph pixels, then draw Chinese over the preserved button.
    label_clear_regions = [
        (5, 3, 90, 21),
        (5, 28, 90, 46),
        (5, 53, 90, 71),
        (5, 78, 90, 96),
        (0, 102, 150, 122),
        (0, 126, 150, 146),
        (105, 3, 190, 21),
        (105, 28, 190, 46),
        (105, 53, 190, 71),
        (154, 102, 248, 122),
        (154, 126, 248, 146),
    ]
    cleared_button_pixels = sum(
        clear_magenta_text_only(original_indices, patched_indices, palette, width, rect)
        for rect in label_clear_regions
    )

    # Right category labels and the bottom on/off text are independent text-only
    # sprites; clear just those regions and redraw, preserving icons and panels.
    for region in [(214, 0, 332, 100), (0, 213, 58, 229), (100, 230, 162, 256)]:
        fill_rect(patched_indices, width, *region, transparent)
    # The far-right atlas padding is palette index 0 in the raw texture.  In
    # true palette preview/runtime it becomes an opaque brown block, so clear it
    # to transparent while leaving the visible frame at x<332 intact.
    cleared_brown_pixels = clear_unused_brown_region(
        patched_indices, palette, width, (332, 0, 512, 256), transparent
    )

    button_font = ImageFont.truetype(str(args.font_medium), 14)
    title_font = ImageFont.truetype(str(args.font_medium), 17)
    bottom_font = ImageFont.truetype(str(args.font_medium), 13)

    button_placements = centered_placements(
        button_font,
        [
            (4, 3, 92, 21, "从头开始"),
            (4, 28, 92, 46, "继续游戏"),
            (4, 53, 92, 71, "设置"),
            (4, 78, 92, 96, "相册"),
            (4, 103, 148, 121, "自由拍照"),
            (4, 126, 148, 144, "剧情回想"),
            (103, 3, 192, 21, "附加"),
            (103, 28, 192, 46, "系统"),
            (103, 53, 192, 71, "相机"),
            (158, 103, 245, 121, "下载"),
            (158, 126, 245, 144, "安装"),
        ],
    )
    def button_label_adjustment(text: str) -> tuple[int, int]:
        # Runtime feedback 2026-06-28: the Chinese labels still sit a little
        # too far to the right on the main menu atlas.  Keep the button art
        # untouched and move only the text mask; "安装" also needs a small
        # vertical lift to sit optically centered in the rounded button.
        if text == "安装":
            return -18, -4
        if text == "剧情回想":
            return -18, -2
        if text in {"系统", "相机"}:
            return -18, -2
        if text in {"自由拍照", "下载"}:
            return -18, -1
        return -18, 0

    button_placements = [
        (x + dx, y + dy, text)
        for x, y, text in button_placements
        for dx, dy in [button_label_adjustment(text)]
    ]

    button_pixels = draw_mask(
        patched_indices,
        width,
        height,
        button_font,
        button_placements,
        [(128, 2)],
        crisp_threshold=128,
    )

    title_placements = [
        (228, 2, "主菜单"),
        (228, 25, "设置"),
        (228, 48, "附加"),
        (228, 72, "相册"),
    ]
    title_stroke_pixels = 0
    title_fill_pixels = draw_mask(
        patched_indices,
        width,
        height,
        title_font,
        title_placements,
        [(128, 255)],
        crisp_threshold=128,
    )
    bottom_pixels = draw_mask(
        patched_indices,
        width,
        height,
        bottom_font,
        [(0, 212, "开 关")],
        [(128, 255)],
        crisp_threshold=128,
    )
    restored_icon_pixels = sum(
        restore_region_from_original(original_indices, patched_indices, width, height, rect)
        for rect in [
            (190, 0, 214, 102),
            (282, 96, 334, 184),
            (56, 188, 260, 212),
            (74, 214, 260, 244),
            (0, 230, 100, 256),
        ]
    )
    # Keep the PhotoKano logo, but remove the obsolete tiny glyph/icon tail that
    # looked like mojibake after the logo in the Chinese preview.
    fill_rect(patched_indices, width, 98, 230, 162, 256, transparent)

    patched = bytearray(original)
    patched[PIXEL_OFFSET : PIXEL_OFFSET + width * height] = bytes(patched_indices)
    if len(patched) != len(original):
        raise SystemExit("patched size changed")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(patched)
    render_preview(patched_indices, palette, width, height, args.preview, (255, 255, 255, 255))
    render_preview(patched_indices, palette, width, height, args.preview_black, (0, 0, 0, 255))
    render_raw_index_preview(patched_indices, width, height, args.raw_preview)

    changed_pixels = sum(1 for a, b in zip(original_indices, patched_indices) if a != b)
    changed_bytes = sum(1 for a, b in zip(original, patched) if a != b)
    manifest = {
        "schema": "photokano-id4096-main-menu-ui-image-patch-v1",
        "status": "PASS_STATIC_IMAGE_PATCH_PENDING_DATA1_INJECTION",
        "source": str(args.source),
        "out": str(args.out),
        "preview": str(args.preview),
        "preview_black": str(args.preview_black),
        "raw_preview": str(args.raw_preview),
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
            "cleared_button_text": cleared_button_pixels,
            "cleared_brown_padding": cleared_brown_pixels,
            "buttons": button_pixels,
            "title_stroke": title_stroke_pixels,
            "title_fill": title_fill_pixels,
            "bottom": bottom_pixels,
            "restored_icons": restored_icon_pixels,
        },
        "translation": {
            "はじめから": "从头开始",
            "つづきから": "继续游戏",
            "コンフィグ": "设置",
            "アルバム": "相册",
            "フリーフォトセッション": "自由拍照",
            "イベント回想": "剧情回想",
            "おまけ": "附加",
            "セッティング": "系统",
            "カメラ": "相机",
            "ダウンロード": "下载",
            "インストール": "安装",
            "メインメニュー": "主菜单",
            "オン オフ": "开 关",
        },
        "layout_notes": "Buttons and labels are redrawn, then non-text UI art is restored from the original image so bullets/icons, page strip, selector bar, preview frame, and the clean PhotoKano logo remain above the Chinese text layer. The obsolete tiny glyphs after the PhotoKano logo stay cleared to avoid mojibake-like UI noise. 2026-06-28C: button labels shifted 12px left after runtime screenshots showed the Chinese text sitting too far right inside the pink buttons.",
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    print(f"wrote {args.preview}")
    print(f"wrote {args.preview_black}")
    print(f"wrote {args.raw_preview}")
    print(f"wrote {args.manifest}")
    print(f"changed_pixels={changed_pixels} changed_bytes={changed_bytes}")


if __name__ == "__main__":
    main()
