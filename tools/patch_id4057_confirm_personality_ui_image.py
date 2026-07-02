from __future__ import annotations

import argparse
import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


PIXEL_OFFSET = 0x80
WIDTH = 512
HEIGHT = 256


def parse_palette(data: bytes) -> list[tuple[int, int, int, int]]:
    chunk = find_chunk(data, 0x05)
    relative_data_offset = int.from_bytes(data[chunk + 0x2C : chunk + 0x30], "little")
    start = chunk + 0x10 + relative_data_offset
    raw = data[start : start + 256 * 4]
    if len(raw) != 1024:
        raise SystemExit("8bpp palette is truncated")
    return [tuple(raw[index * 4 : index * 4 + 4]) for index in range(256)]


def find_chunk(data: bytes, chunk_type: int) -> int:
    pos = 0x10
    while pos + 0x10 <= len(data):
        current_type = int.from_bytes(data[pos : pos + 2], "little")
        total_size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        if current_type == chunk_type:
            return pos
        if current_type in (2, 3) and total_size >= 0x20:
            nested = pos + 0x10
            nested_end = pos + total_size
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
        if total_size <= 0:
            break
        pos += total_size
    raise SystemExit(f"chunk type {chunk_type:#x} not found")


def fill_rect(indices: list[int], width: int, x0: int, y0: int, x1: int, y1: int, value: int) -> int:
    changed = 0
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            pos = row + x
            if indices[pos] != value:
                indices[pos] = value
                changed += 1
    return changed


def draw_text(
    indices: list[int],
    width: int,
    height: int,
    font: ImageFont.FreeTypeFont,
    placements: list[tuple[int, int, str]],
    ramp: list[tuple[int, int]],
) -> int:
    if not placements:
        return 0

    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    for x, y, text in placements:
        draw.text((x, y), text, fill=255, font=font)

    alpha = mask.load()
    changed = 0
    ramp_sorted = sorted(ramp, reverse=True)
    for y in range(height):
        row = y * width
        for x in range(width):
            a = alpha[x, y]
            if a <= 8:
                continue
            out_index = None
            for threshold, index in ramp_sorted:
                if a >= threshold:
                    out_index = index
                    break
            if out_index is None:
                continue
            pos = row + x
            if indices[pos] != out_index:
                indices[pos] = out_index
                changed += 1
    return changed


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
    img = Image.alpha_composite(Image.new("RGBA", (width, height), background), image)
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out)


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch id4057 name/personality confirmation UI into Simplified Chinese.")
    parser.add_argument("--source", type=Path, default=Path("extracted_samples/gscfile_full_dec/id4057.dec.bin"))
    parser.add_argument("--out", type=Path, default=Path("localization_assets/builds/full_final_candidate/ui/id4057.dec.bin"))
    parser.add_argument("--preview-black", type=Path, default=Path("localization_assets/working/id4057_confirm_personality_cn_preview_black.png"))
    parser.add_argument("--preview-white", type=Path, default=Path("localization_assets/working/id4057_confirm_personality_cn_preview_white.png"))
    parser.add_argument("--manifest", type=Path, default=Path("localization_assets/working/id4057_confirm_personality_image_manifest.json"))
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
        raise SystemExit(f"unexpected id4057 format/dimensions: format={image_format} {width}x{height}")

    palette = parse_palette(original)
    original_indices = list(original[PIXEL_OFFSET : PIXEL_OFFSET + width * height])
    patched_indices = list(original_indices)
    transparent = 239

    cleared = 0
    # Right-side baked Japanese text block: question, yes/no variants, and personality names.
    # The left brown confirmation frame and sunflower ornaments are outside this area.
    cleared += fill_rect(patched_indices, width, 170, 0, 512, 112, transparent)

    choice_font = ImageFont.truetype(str(args.font_medium), 10)
    list_font = ImageFont.truetype(str(args.font_medium), 14)

    white_ramp = [
        (248, 255),
        (232, 254),
        (216, 253),
        (200, 252),
        (184, 251),
        (168, 250),
        (152, 249),
        (136, 248),
        (120, 247),
        (104, 246),
        (88, 245),
        (72, 244),
        (56, 243),
        (40, 242),
        (24, 241),
        (9, 240),
    ]
    yellow_ramp = [(220, 180), (175, 162), (130, 147), (85, 131), (35, 116)]

    white_pixels = draw_text(
        patched_indices,
        width,
        height,
        list_font,
        [
            (368, 2, "健谈"),
            (368, 20, "美食  色色"),
            (368, 38, "感性"),
            (368, 56, "运动"),
            (368, 74, "爱玩"),
            (368, 92, "会话达人"),
        ],
        white_ramp,
    )
    # Keep option glyphs crisp. Low-alpha antialias pixels from this atlas can
    # be cropped as small white specks by the runtime option compositor.
    choice_white_ramp = [(220, 255), (170, 254), (120, 253)]
    choice_yellow_ramp = [(220, 180), (170, 162), (120, 147)]
    choice_white_pixels = draw_text(
        patched_indices,
        width,
        height,
        choice_font,
        [
            (185, 16, "是"),
            (232, 16, "否"),
        ],
        choice_white_ramp,
    )
    yellow_pixels = draw_text(
        patched_indices,
        width,
        height,
        choice_font,
        [(185, 34, "是"), (232, 34, "否")],
        choice_yellow_ramp,
    )

    patched = bytearray(original)
    patched[PIXEL_OFFSET : PIXEL_OFFSET + width * height] = bytes(patched_indices)
    if len(patched) != len(original):
        raise SystemExit("patched size changed")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(patched)
    render_preview(patched_indices, palette, width, height, args.preview_black, (0, 0, 0, 255))
    render_preview(patched_indices, palette, width, height, args.preview_white, (255, 255, 255, 255))

    changed_pixels = sum(1 for a, b in zip(original_indices, patched_indices) if a != b)
    changed_bytes = sum(1 for a, b in zip(original, patched) if a != b)
    manifest = {
        "schema": "photokano-id4057-confirm-personality-image-patch-v1",
        "status": "PASS_STATIC_IMAGE_PATCH_PENDING_DATA1_INJECTION",
        "source": str(args.source),
        "out": str(args.out),
        "preview_black": str(args.preview_black),
        "preview_white": str(args.preview_white),
        "width": width,
        "height": height,
        "format": "8bpp indexed GIM/MIG",
        "palette_preserved": True,
        "size_preserved": len(patched) == len(original),
        "changed_pixels": changed_pixels,
        "changed_bytes": changed_bytes,
        "cleared_pixels": cleared,
        "drawn_white_pixels": white_pixels + choice_white_pixels,
        "drawn_yellow_pixels": yellow_pixels,
        "translations": {
            "これでよろしいですか？": "这样可以吗？",
            "性格：真面目": "性格：认真",
            "はい": "是",
            "いいえ": "否",
            "おしゃべり": "健谈",
            "グルメ": "美食",
            "エッチ": "色色",
            "センチメンタル": "感性",
            "スポーツ": "运动",
            "遊び好き": "爱玩",
            "会話マスター": "会话达人",
        },
        "layout_notes": "Only the right-side baked Japanese confirmation/personality labels are cleared and redrawn. The left dialog frame, sunflower ornaments, arrows, and transparent atlas areas are preserved.",
        "runtime_notes": "The baked prompt line above the yes/no rows is intentionally left transparent. The localized prompt and selected personality are rendered by runtime EBOOT text; leaving a static prompt here can be clipped into the option UVs as white specks.",
    }
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"wrote {args.out}")
    print(f"wrote {args.preview_black}")
    print(f"wrote {args.preview_white}")
    print(f"wrote {args.manifest}")
    print(f"changed_pixels={changed_pixels} changed_bytes={changed_bytes}")


if __name__ == "__main__":
    main()
