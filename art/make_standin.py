#!/usr/bin/env python3
"""Writes the stand-in layers into art/standin: simple robot Boys that stand in for the real art
until it arrives, so the whole pipeline (build, store on chain, draw, deploy) can be tested.

    python3 -I art/make_standin.py
    python3 -I art/make_standin.py --big DIR   the stand-in plus a heavy hidden layer, for tests of
                                               art that needs several data contracts

Every file carries the mark "QB STAND-IN ART", which build_art.py notices and flags, and the
deploy script refuses on mainnet. The pieces also exercise what real art files do: gradients with
ids (Backgrounds), a CSS <style> block (Jacket), an XML declaration and editor data (Hoodie), a PNG
layer (Pixel eyes) and an empty piece (no headwear).
"""

import struct
import sys
import zlib
from pathlib import Path

MARK = "QB STAND-IN ART"
HEAD = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 1000">'
INK = "#14161c"


def svg(body: str) -> str:
    return f"{HEAD}<!-- {MARK} -->{body}</svg>\n"


BACKGROUNDS = {
    "Midnight#30": ("#1c2a4a", "#070a14"),
    "Dusk#25": ("#4a2a5e", "#120a1c"),
    "Ember#15": ("#6e3218", "#1a0b06"),
    "Moss#20": ("#244a32", "#08140c"),
}
background_files = {
    name: svg(f'<defs><radialGradient id="glow" cx="50%" cy="40%" r="75%"><stop offset="0" stop-color="{a}"/>'
              f'<stop offset="1" stop-color="{b}"/></radialGradient></defs>'
              '<rect width="1000" height="1000" fill="url(#glow)"/>')
    for name, (a, b) in BACKGROUNDS.items()
}
background_files["Static#10"] = svg(
    '<rect width="1000" height="1000" fill="#0c0e12"/><g fill="#2a2f3a">'
    + "".join(f'<rect x="{(i * 137) % 1000}" y="{(i * 251) % 1000}" width="8" height="8"/>' for i in range(60))
    + "</g>")

NECK = f'<rect x="450" y="610" width="100" height="110" fill="#8c93a0" stroke="{INK}" stroke-width="10"/>'
BODY = {
    "Hoodie#35": (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" '
        f'viewBox="0 0 1000 1000" inkscape:version="1.3"><!-- {MARK} --><metadata>made by make_standin.py</metadata>'
        f'{NECK}<path d="M230 1000 V800 Q230 690 380 680 H620 Q770 690 770 800 V1000 Z" fill="#3b6fd4" '
        f'stroke="{INK}" stroke-width="10" inkscape:label="hoodie"/>'
        f'<path d="M420 680 L500 790 L580 680" fill="none" stroke="{INK}" stroke-width="10"/></svg>\n'),
    "Jacket#30": svg(
        '<style>.cls-1{fill:#2b2f38;stroke:#14161c;stroke-width:10}.cls-2{fill:#c9ced6}</style>'
        f'{NECK}<path class="cls-1" d="M240 1000 V790 Q240 700 370 690 H630 Q760 700 760 790 V1000 Z"/>'
        '<path class="cls-2" d="M440 690 L500 860 L560 690 Z"/>'),
    "Suit#20": svg(
        f'{NECK}<path d="M250 1000 V800 Q250 700 380 690 H620 Q750 700 750 800 V1000 Z" fill="#1d2230" '
        f'stroke="{INK}" stroke-width="10"/><path d="M480 700 L520 700 L540 900 L500 950 L460 900 Z" fill="#c0392b"/>'),
    "Plate Armor#15": svg(
        f'{NECK}<path d="M230 1000 V780 Q230 690 380 685 H620 Q770 690 770 780 V1000 Z" fill="#7d8796" '
        f'stroke="{INK}" stroke-width="10"/><path d="M300 800 H700 M300 880 H700 M300 960 H700" stroke="{INK}" '
        'stroke-width="8"/>'),
}

SKIN = "#b9c2cf"
HEADS = {
    "Round#40": f'<circle cx="500" cy="430" r="210" fill="{SKIN}" stroke="{INK}" stroke-width="12"/>',
    "Boxy#30": f'<rect x="290" y="230" width="420" height="400" rx="50" fill="{SKIN}" stroke="{INK}" stroke-width="12"/>',
    "Tall#20": f'<rect x="320" y="190" width="360" height="450" rx="90" fill="#c8b98f" stroke="{INK}" stroke-width="12"/>',
    "Hex#10": (f'<polygon points="500,215 690,325 690,535 500,645 310,535 310,325" fill="#9fb4a8" stroke="{INK}" '
               'stroke-width="12"/>'),
}
head_files = {n: svg(b) for n, b in HEADS.items()}

EYES = {
    "Dots#35": f'<circle cx="420" cy="420" r="28" fill="{INK}"/><circle cx="580" cy="420" r="28" fill="{INK}"/>',
    "Visor#25": '<rect x="330" y="385" width="340" height="72" rx="36" fill="#18e0ff" stroke="#14161c" stroke-width="10"/>',
    "Slits#20": f'<rect x="360" y="410" width="110" height="20" rx="10" fill="{INK}"/>'
                f'<rect x="530" y="410" width="110" height="20" rx="10" fill="{INK}"/>',
    "Qubit#12": "".join(
        f'<circle cx="{x}" cy="420" r="38" fill="none" stroke="#7a3cff" stroke-width="9"/>'
        f'<ellipse cx="{x}" cy="420" rx="38" ry="12" fill="none" stroke="#7a3cff" stroke-width="5"/>'
        f'<circle cx="{x + 14}" cy="406" r="10" fill="#7a3cff"/>' for x in (420, 580)),
}
eye_files = {n: svg(b) for n, b in EYES.items()}

MOUTHS = {
    "Flat#35": f'<rect x="430" y="535" width="140" height="18" rx="9" fill="{INK}"/>',
    "Smile#30": f'<path d="M420 525 Q500 600 580 525" fill="none" stroke="{INK}" stroke-width="16" stroke-linecap="round"/>',
    "Open#20": f'<ellipse cx="500" cy="550" rx="48" ry="30" fill="{INK}"/><ellipse cx="500" cy="562" rx="26" ry="12" fill="#c0392b"/>',
    "Grill#15": f'<rect x="420" y="520" width="160" height="56" rx="8" fill="#5b6270" stroke="{INK}" stroke-width="8"/>'
                + "".join(f'<line x1="{x}" y1="524" x2="{x}" y2="572" stroke="{INK}" stroke-width="6"/>' for x in (460, 500, 540)),
}
mouth_files = {n: svg(b) for n, b in MOUTHS.items()}

HATS = {
    "None#40": "",
    "Antenna#25": f'<line x1="500" y1="225" x2="500" y2="110" stroke="{INK}" stroke-width="12"/>'
                  '<circle cx="500" cy="95" r="26" fill="#ff3b6b" stroke="#14161c" stroke-width="8"/>',
    "Cap#15": f'<path d="M300 300 Q300 150 500 150 Q700 150 700 300 Z" fill="#e8a33d" stroke="{INK}" stroke-width="10"/>'
              f'<rect x="560" y="280" width="220" height="34" rx="17" fill="#e8a33d" stroke="{INK}" stroke-width="10"/>',
    "Halo#12": '<ellipse cx="500" cy="150" rx="170" ry="36" fill="none" stroke="#ffd84a" stroke-width="18"/>',
    "Crown#8": f'<polygon points="350,250 350,130 425,190 500,110 575,190 650,130 650,250" fill="#ffd84a" '
               f'stroke="{INK}" stroke-width="10"/>',
}
hat_files = {n: svg(b) for n, b in HATS.items()}

RULES = f"""# {MARK}
# Pieces that never appear together, one pair a line.
Headwear/Halo + Eyes/Visor
Headwear/Cap + Head/Tall
"""


def png(width: int, height: int, pixels: dict) -> bytes:
    """An RGBA PNG; `pixels` maps (x, y) to (r, g, b, a), the rest is transparent."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(
        b"\x00" + b"".join(bytes(pixels.get((x, y), (0, 0, 0, 0))) for x in range(width)) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\x00" + MARK.encode())
            + chunk(b"IDAT", zlib.compress(rows, 9))
            + chunk(b"IEND", b""))


def pixel_eyes() -> bytes:
    """20x20 pixel art over the 1000-unit canvas: each pixel is 50 units."""
    green = (60, 255, 120, 255)
    px = {}
    for x0 in (7, 11):
        for x in (x0, x0 + 1):
            px[(x, 8)] = green
    return png(20, 20, px)


def write(root: Path) -> None:
    layers = {
        "1-Background": background_files,
        "2-Body": BODY,
        "3-Head": head_files,
        "4-Eyes": eye_files,
        "5-Mouth": mouth_files,
        "6-Headwear": hat_files,
    }
    for folder, files in layers.items():
        d = root / folder
        d.mkdir(parents=True, exist_ok=True)
        for old in d.iterdir():
            if old.is_file() and old.suffix in (".svg", ".png"):
                old.unlink()
        for name, text in files.items():
            (d / f"{name}.svg").write_text(text if text.startswith("<?xml") or text.startswith("<svg") else svg(text),
                                           encoding="utf-8")
    (root / "4-Eyes" / "Pixel#8.png").write_bytes(pixel_eyes())
    (root / "rules.txt").write_text(RULES, encoding="utf-8")


def write_big(root: Path) -> None:
    """The stand-in plus "0-Texture", drawn first (hidden behind the background): 12 pieces of
    about 3.5 KB each, so the art file needs three data contracts."""
    write(root)
    d = root / "0-Texture"
    d.mkdir(parents=True, exist_ok=True)
    for k in range(12):
        rects = "".join(
            f'<rect x="{(i * 97 + k * 31) % 990}" y="{(i * 61 + k * 17) % 990}" width="9" height="9" '
            f'fill="#{(i * 2654435761 + k) % 0xFFFFFF:06x}"/>' for i in range(64))
        (d / f"Grain {k + 1}.svg").write_text(svg(rects), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--big":
        write_big(Path(sys.argv[2]))
        print(f"wrote the big stand-in layers to {sys.argv[2]}")
    else:
        out = Path(__file__).resolve().parent / "standin"
        write(out)
        print(f"wrote the stand-in layers to {out}")
    sys.exit(0)
