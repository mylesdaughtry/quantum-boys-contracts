#!/usr/bin/env python3
"""Turns the Quantum Boys layer files into the one file that goes on Ethereum.

    python3 -I art/build_art.py              your art:       art/layers  -> art/build
    python3 -I art/build_art.py --stand-in   the stand-in:   art/standin -> art/build

The source folder holds:

    1-Background/Night Sky#20.svg    one folder per layer, drawn in number order (1 at the back);
    2-Body/Hoodie#5.png              one file per piece, named "Piece name#weight" (a higher weight
    ...                              is more common; no weight means 1). SVG or PNG, one canvas size.
    rules.txt                        optional: pieces that must never appear together, one pair a
                                     line, e.g.  Headwear/Halo + Eyes/Visor
    unrevealed.svg (or .png)         optional: what every Boy shows before the reveal. Without it,
                                     the most common Boy is shown blurred.

It writes, into the out folder:

    art.bin     what the deploy script stores on Ethereum, byte for byte
    art.json    what is in it: the 512 Boys' pieces, how often each piece appears, sizes, the hash
    rarity.txt  the same counts, for reading

The 512 Boys are 512 different combinations, picked by weight from your pieces (and the rules), in
an order fixed by the art itself. They are public before the sale; which Boy gets which is decided
by the reveal after the sale. Change any file and the combinations are picked again.

Standard library only. Nothing is sent anywhere.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import struct
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

MAGIC = b"QBA1"
BOYS = 512
HEADER = 40
ENTRY = 16
MAX_CATEGORIES = 32
MAX_PIECES = 256  # a combination stores each piece as one byte
MAX_NAME = 64
CHUNK = 24_575  # bytes per data contract: the 24,576-byte code limit, less the leading STOP
FLAG_STAND_IN = 1
FLAG_MIST = 2  # no unrevealed picture: show the most common Boy, blurred
STAND_IN_MARK = b"QB STAND-IN ART"
MAX_ATTEMPTS = 200_000

SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
XML_NS = "http://www.w3.org/XML/1998/namespace"
TEXT_ELEMENTS = {"text", "tspan", "textPath"}
DROPPED_ELEMENTS = {"metadata", "title", "desc"}
# What a drawing may contain. Everything else is refused, by exact name: the art is also pasted into
# an HTML page (the hover page), where an element that is not SVG, or one spelled with other capital
# letters, would become part of the web page itself.
ALLOWED_ELEMENTS = {
    "g", "defs", "symbol", "use", "svg", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
    "text", "tspan", "textPath", "image", "linearGradient", "radialGradient", "stop", "pattern", "clipPath",
    "mask", "marker", "filter", "style",
    "feBlend", "feColorMatrix", "feComponentTransfer", "feComposite", "feConvolveMatrix", "feDiffuseLighting",
    "feDisplacementMap", "feDistantLight", "feDropShadow", "feFlood", "feFuncA", "feFuncB", "feFuncG", "feFuncR",
    "feGaussianBlur", "feMerge", "feMergeNode", "feMorphology", "feOffset", "fePointLight", "feSpecularLighting",
    "feSpotLight", "feTile", "feTurbulence",
}
ANIMATION_ELEMENTS = {"animate", "animateTransform", "animateMotion", "animateColor", "set", "mpath", "discard"}
# Settings an element may carry. Anything else is refused by name.
ALLOWED_ATTRS = {
    # identity and styling
    "id", "class", "style", "transform", "href",
    # geometry
    "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "fr", "width", "height", "d",
    "points", "pathLength", "dx", "dy", "rotate", "textLength", "lengthAdjust", "startOffset", "method",
    "spacing", "side", "viewBox", "preserveAspectRatio",
    # gradients, patterns, masks, markers
    "gradientUnits", "gradientTransform", "spreadMethod", "offset", "patternUnits", "patternContentUnits",
    "patternTransform", "maskUnits", "maskContentUnits", "clipPathUnits", "markerUnits", "markerWidth",
    "markerHeight", "refX", "refY", "orient",
    # filters
    "filterUnits", "primitiveUnits", "in", "in2", "result", "stdDeviation", "type", "values", "mode", "operator",
    "k1", "k2", "k3", "k4", "scale", "xChannelSelector", "yChannelSelector", "baseFrequency", "numOctaves", "seed",
    "stitchTiles", "surfaceScale", "diffuseConstant", "specularConstant", "specularExponent", "kernelMatrix",
    "order", "divisor", "bias", "targetX", "targetY", "edgeMode", "kernelUnitLength", "preserveAlpha", "radius",
    "tableValues", "slope", "intercept", "amplitude", "exponent", "azimuth", "elevation", "z", "pointsAtX",
    "pointsAtY", "pointsAtZ", "limitingConeAngle",
    # presentation
    "alignment-baseline", "baseline-shift", "clip", "clip-path", "clip-rule", "color", "color-interpolation",
    "color-interpolation-filters", "color-rendering", "direction", "display", "dominant-baseline", "fill",
    "fill-opacity", "fill-rule", "filter", "flood-color", "flood-opacity", "font", "font-family",
    "font-feature-settings", "font-kerning", "font-size", "font-size-adjust", "font-stretch", "font-style",
    "font-variant", "font-weight", "image-rendering", "isolation", "kerning", "letter-spacing", "lighting-color",
    "line-height", "marker", "marker-start", "marker-mid", "marker-end", "mask", "mask-type", "mix-blend-mode",
    "opacity", "overflow", "paint-order", "pointer-events", "shape-rendering", "stop-color", "stop-opacity",
    "stroke", "stroke-dasharray", "stroke-dashoffset", "stroke-linecap", "stroke-linejoin", "stroke-miterlimit",
    "stroke-opacity", "stroke-width", "text-anchor", "text-decoration", "text-rendering", "transform-box",
    "transform-origin", "unicode-bidi", "vector-effect", "visibility", "white-space", "word-spacing", "writing-mode",
}
# Editor leftovers that change nothing on screen: dropped without a word.
DROPPED_ATTRS = {"role", "tabindex", "version", "baseProfile", "enable-background", "focusable", "xmlns"}
DROPPED_ATTR_PREFIXES = ("data-", "aria-")
# Elements whose href points at something else inside the same file.
LOCAL_HREF_ELEMENTS = {"use", "textPath", "linearGradient", "radialGradient", "pattern", "filter"}
# The only functions a value or a CSS rule may call. None of them can load a file except url(),
# which must point inside the file.
SAFE_FUNCTIONS = {
    "url", "rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch", "color", "color-mix",
    "matrix", "translate", "translatex", "translatey", "scale", "scalex", "scaley", "rotate", "skew", "skewx",
    "skewy", "calc", "min", "max", "clamp", "var", "blur", "brightness", "contrast", "drop-shadow", "grayscale",
    "hue-rotate", "invert", "opacity", "saturate", "sepia", "cubic-bezier", "steps",
}
ROOT_ONLY_ATTRS = {"width", "height", "viewBox", "version", "x", "y", "preserveAspectRatio",
                   "enable-background", "baseProfile", "zoomAndPan", "contentScriptType", "contentStyleType"}
EMBEDDED_IMAGE = re.compile(r"data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]*")
NAME_OK = re.compile(r"[ -~]+")  # printable ASCII; quotes, backslashes and <> are refused below
LAYER_DIR = re.compile(r"^(\d+)\s*[-_. ]\s*(.+)$")
URL_REF = re.compile(r"""url\(\s*(['"]?)\s*([^'")\s]*)\s*\1\s*\)""", re.I)
ANY_URL = re.compile(r"url\s*\(", re.I)
FUNCTION = re.compile(r"([A-Za-z_-][\w-]*)\s*\(", re.A)
SCHEME = re.compile(r"\b(?:javascript|vbscript|data|https?|ftp|file|blob|wss?|mailto|tel)\s*:", re.I)
CSS_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
CSS_ID = re.compile(r"#([A-Za-z_][\w-]*)")
# A selector made only of element names, classes and ids, joined by "inside" (a space) or "child of" (>).
_IDENT = r"[A-Za-z_][\w-]*"
_COMPOUND = rf"(?:(?:{_IDENT}|\*)(?:[.#]{_IDENT})*|(?:[.#]{_IDENT})+)"
SIMPLE_SELECTOR = re.compile(rf"{_COMPOUND}(?:\s*>\s*{_COMPOUND}|\s+{_COMPOUND})*", re.A)


class ArtError(Exception):
    """Something in the layer files that has to be fixed. The message says what and where."""


# ------------------------------------------------------------------------------ reading the folder

@dataclass
class Piece:
    name: str
    weight: int
    path: Path
    data: bytes
    fragment: str = ""


@dataclass
class Category:
    name: str
    order: int
    pieces: list[Piece] = field(default_factory=list)


@dataclass
class Source:
    categories: list[Category]
    rules: list[tuple[tuple[int, int], tuple[int, int]]]
    rules_text: str
    unrevealed: Path | None


def _check_name(name: str, where: str) -> str:
    name = name.strip()
    if not name:
        raise ArtError(f"{where}: the name is empty")
    if len(name) > MAX_NAME:
        raise ArtError(f"{where}: the name is longer than {MAX_NAME} characters")
    if not NAME_OK.fullmatch(name) or any(c in name for c in '"\\<>'):
        raise ArtError(f'{where}: use plain letters, digits, spaces and simple punctuation (no quotes, \\, < or >)')
    return name


def read_source(src: Path) -> Source:
    if not src.is_dir():
        raise ArtError(f"{src}: no such folder")
    categories: list[Category] = []
    for d in sorted(p for p in src.iterdir() if p.is_dir() and not p.name.startswith(".")):
        m = LAYER_DIR.match(d.name)
        if not m:
            raise ArtError(f'{d}: a layer folder must start with its number, like "1-Background"')
        cat = Category(_check_name(m.group(2), str(d)), int(m.group(1)))
        for f in sorted(p for p in d.iterdir() if p.is_file() and not p.name.startswith(".")):
            if f.suffix.lower() not in (".svg", ".png"):
                raise ArtError(f"{f}: only .svg and .png files can be layers")
            stem = f.stem
            weight = 1
            if "#" in stem:
                stem, w = stem.rsplit("#", 1)
                if not w.strip().isdigit() or int(w) < 1:
                    raise ArtError(f'{f}: the weight after "#" must be a whole number of 1 or more')
                weight = int(w)
            cat.pieces.append(Piece(_check_name(stem, str(f)), weight, f, f.read_bytes()))
        if not cat.pieces:
            raise ArtError(f"{d}: the folder has no .svg or .png files")
        if len(cat.pieces) > MAX_PIECES:
            raise ArtError(f"{d}: at most {MAX_PIECES} pieces per layer")
        names = [p.name.lower() for p in cat.pieces]
        if len(set(names)) != len(names):
            raise ArtError(f"{d}: two pieces have the same name")
        categories.append(cat)
    if not categories:
        raise ArtError(f"{src}: no layer folders (like 1-Background) found")
    if len(categories) > MAX_CATEGORIES:
        raise ArtError(f"{src}: at most {MAX_CATEGORIES} layers")
    orders = [c.order for c in categories]
    if len(set(orders)) != len(orders):
        raise ArtError(f"{src}: two layer folders have the same number")
    categories.sort(key=lambda c: c.order)
    if len({c.name.lower() for c in categories}) != len(categories):
        raise ArtError(f"{src}: two layer folders have the same name")
    if any(c.name.lower() in ("state", "revealed") for c in categories):
        raise ArtError(f'{src}: "State" and "Revealed" are taken (the contract adds them); rename that layer')

    rules_path = src / "rules.txt"
    rules_text = rules_path.read_text(encoding="utf-8") if rules_path.exists() else ""
    rules = parse_rules(rules_text, categories)

    unrevealed = [p for p in src.iterdir() if p.is_file() and p.stem.lower() == "unrevealed"]
    if len(unrevealed) > 1:
        raise ArtError(f"{src}: more than one unrevealed file")
    if unrevealed and unrevealed[0].suffix.lower() not in (".svg", ".png"):
        raise ArtError(f"{unrevealed[0]}: the unrevealed picture must be .svg or .png")
    return Source(categories, rules, rules_text, unrevealed[0] if unrevealed else None)


def parse_rules(text: str, categories: list[Category]):
    rules = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("+")]
        if len(parts) != 2:
            raise ArtError(f'rules.txt line {n}: write one pair a line, like "Headwear/Halo + Eyes/Visor"')
        pair = tuple(_find_piece(p, categories, n) for p in parts)
        if pair[0][0] == pair[1][0]:
            raise ArtError(f"rules.txt line {n}: both pieces are in the same layer, so they never meet anyway")
        rules.append(pair)
    return rules


def _find_piece(ref: str, categories: list[Category], line: int) -> tuple[int, int]:
    if "/" not in ref:
        raise ArtError(f'rules.txt line {line}: "{ref}" should be Layer/Piece, like Eyes/Visor')
    cname, pname = (s.strip().lower() for s in ref.split("/", 1))
    for ci, c in enumerate(categories):
        if c.name.lower() == cname:
            for pi, p in enumerate(c.pieces):
                if p.name.lower() == pname:
                    return ci, pi
            raise ArtError(f'rules.txt line {line}: layer {c.name} has no piece "{ref.split("/", 1)[1].strip()}"')
    raise ArtError(f'rules.txt line {line}: no layer called "{ref.split("/", 1)[0].strip()}"')


# ------------------------------------------------------------------------------ SVG layers

def _num(x: float) -> str:
    if x == int(x):
        return str(int(x))
    return f"{x:.6f}".rstrip("0").rstrip(".")


def _local(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        ns, name = tag[1:].split("}", 1)
        return ns, name
    return "", tag


def _esc_text(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _esc_attr(s: str) -> str:
    return _esc_text(s).replace('"', "&quot;")


def svg_viewbox(data: bytes, where: str) -> tuple[float, float, float, float]:
    root = _parse_svg(data, where)
    return _viewbox(root, where)


def _parse_svg(data: bytes, where: str) -> ET.Element:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ArtError(f"{where}: not a UTF-8 text file") from None
    if "<!ENTITY" in text:
        raise ArtError(f"{where}: the file declares XML entities; export it again without "
                       "editing data (in Illustrator: untick 'Preserve Illustrator Editing Capabilities')")
    text = re.sub(r"<!DOCTYPE[^>\[]*(\[[^\]]*\])?\s*>", "", text, count=1)
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ArtError(f"{where}: not a valid SVG file ({e})") from None
    ns, name = _local(root.tag)
    if name != "svg" or ns not in ("", SVG_NS):
        raise ArtError(f"{where}: not an SVG file (the outer element is not <svg>)")
    return root


def _viewbox(root: ET.Element, where: str) -> tuple[float, float, float, float]:
    vb = root.get("viewBox")
    try:
        if vb:
            x, y, w, h = (float(v) for v in re.split(r"[\s,]+", vb.strip()))
        else:
            x = y = 0.0
            w = float(re.sub(r"px$", "", root.get("width", "").strip()))
            h = float(re.sub(r"px$", "", root.get("height", "").strip()))
    except ValueError:
        raise ArtError(f"{where}: can't read the canvas size (give the <svg> a viewBox)") from None
    if not (w > 0 and h > 0) or any(math.isinf(v) or math.isnan(v) for v in (x, y, w, h)):
        raise ArtError(f"{where}: the canvas size is not usable")
    return x, y, w, h


def _check_element(name: str, where: str) -> None:
    if name in ANIMATION_ELEMENTS:
        raise ArtError(f"{where}: has an animation (<{name}>); layers must be still pictures")
    if name not in ALLOWED_ELEMENTS:
        raise ArtError(f"{where}: has a <{name}> element, which a layer can't have (only shapes, groups, "
                       "gradients, patterns, masks, filters, text and embedded pictures)")


def _check_attr_name(name: str, where: str) -> None:
    if name.lower().startswith("on"):
        raise ArtError(f"{where}: has a script attribute ({name})")
    if name not in ALLOWED_ATTRS:
        raise ArtError(f'{where}: has a setting this builder does not accept ({name}="..."); remove it, '
                       "or ask for it to be added if the art needs it")


def _check_value(value: str, where: str) -> None:
    """A setting's value or a block of CSS: nothing in it may reach outside the file."""
    if "\\" in value:
        raise ArtError(f"{where}: has a backslash in a value; write it out plainly")
    if "<" in value or "/*" in value:
        raise ArtError(f"{where}: has a < or a /* comment inside a value or its CSS")
    if "//" in value or SCHEME.search(value):
        raise ArtError(f"{where}: refers to another file or address ({value.strip()[:40]}); everything must be inside the SVG")
    for m in FUNCTION.finditer(value):
        if m.group(1).lower() not in SAFE_FUNCTIONS:
            raise ArtError(f"{where}: uses {m.group(1)}(...), which a layer can't use")
    for m in URL_REF.finditer(value):
        if not m.group(2).startswith("#"):
            raise ArtError(f"{where}: refers to another file ({m.group(2)[:40]}); everything must be inside the SVG")
    if ANY_URL.search(URL_REF.sub("", value)):
        raise ArtError(f"{where}: has a url(...) this builder can't read; point it at something inside the SVG, like url(#name)")


def _check_href(element: str, value: str, where: str) -> None:
    v = value.strip()
    if element == "image":
        if not EMBEDDED_IMAGE.fullmatch(v):
            raise ArtError(f"{where}: links to another file ({v[:40]}); embed the picture (PNG, JPEG, GIF or WebP) in the SVG")
    elif element in LOCAL_HREF_ELEMENTS:
        if not v.startswith("#") or len(v) < 2:
            raise ArtError(f"{where}: links to another file ({v[:40]}); everything must be inside the SVG")
    else:
        raise ArtError(f"{where}: a <{element}> element can't have a link")


def _css_rules(text: str, where: str) -> list[tuple[list[str], str]]:
    """The rules of a <style> block as (selectors, declarations). Only plain rules with simple
    selectors are accepted, so a layer's CSS can be kept to that layer's own elements."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    if "@" in text:
        raise ArtError(f"{where}: its CSS uses @-rules; export with presentation attributes instead of CSS")
    _check_value(text, where)
    rules = []
    end = 0
    for m in CSS_RULE.finditer(text):
        if text[end:m.start()].strip():
            raise ArtError(f"{where}: can't read its CSS; export with presentation attributes instead")
        end = m.end()
        selectors = [sel.strip() for sel in m.group(1).split(",") if sel.strip()]
        for sel in selectors:
            if not SIMPLE_SELECTOR.fullmatch(sel):
                raise ArtError(f'{where}: its CSS has a selector this builder does not accept ("{sel[:40]}"); use '
                               "plain class, id or element names, or export with presentation attributes instead of CSS")
        if selectors:
            rules.append((selectors, m.group(2).strip()))
    if text[end:].strip():
        raise ArtError(f"{where}: can't read its CSS; export with presentation attributes instead")
    return rules


def svg_fragment(data: bytes, prefix: str, where: str) -> str:
    """The layer's drawing, ready to sit next to the other layers: every id gets `prefix`, its CSS
    only reaches its own elements, and only the elements, settings and functions on the lists at
    the top of this file are accepted, so nothing in it can run code or load another file."""
    root = _parse_svg(data, where)
    ids = {el.get("id") for el in root.iter() if el.get("id")}

    def fix_refs(value: str) -> str:
        _check_value(value, where)

        def url(m: re.Match) -> str:
            name = m.group(2)[1:]
            return f"url(#{prefix}{name})" if name in ids else f"url(#{name})"

        return URL_REF.sub(url, value)

    def attrs(el: ET.Element, is_root: bool) -> str:
        element_name = "g" if is_root else _local(el.tag)[1]
        out = []
        for key, value in el.attrib.items():
            ns, name = _local(key)
            if ns == XLINK_NS and name == "href":
                ns, name = "", "href"
            elif ns == XML_NS and name == "space":
                if value not in ("preserve", "default"):
                    raise ArtError(f"{where}: xml:space must be preserve or default")
                out.append(f' xml:space="{value}"')
                continue
            elif ns:
                continue  # editor data (inkscape:, sodipodi:, ...)
            if is_root and name in ROOT_ONLY_ATTRS:
                continue
            if name in DROPPED_ATTRS or name.startswith(DROPPED_ATTR_PREFIXES):
                continue
            _check_attr_name(name, where)
            if name == "href":
                _check_href(element_name, value, where)
                v = value.strip()
                value = (f"#{prefix}{v[1:]}" if v[1:] in ids else v) if v.startswith("#") else v
            elif name == "id":
                value = prefix + value
            elif name == "class" and is_root:
                value = f"{prefix} {value}"
            else:
                value = fix_refs(value)
            out.append(f' {name}="{_esc_attr(value)}"')
        if is_root and "class" not in el.attrib:
            out.append(f' class="{prefix}"')
        return "".join(out)

    def css(text: str) -> str:
        rules = []
        for selectors, declarations in _css_rules(text, where):
            scoped = []
            for sel in selectors:
                sel = CSS_ID.sub(lambda i: f"#{prefix}{i.group(1)}" if i.group(1) in ids else i.group(0), sel)
                scoped.append(f".{prefix} {sel}")
            rules.append(",".join(scoped) + "{" + fix_refs(declarations) + "}")
        return "".join(rules)

    def element(el: ET.Element) -> str:
        ns, name = _local(el.tag)
        if ns not in ("", SVG_NS):
            return ""  # editor data
        if name in DROPPED_ELEMENTS:
            return ""
        _check_element(name, where)
        if name == "style":
            body = css(el.text or "")
            return f"<style>{_esc_text(body)}</style>" if body else ""
        text_here = name in TEXT_ELEMENTS
        inner = []
        if text_here and el.text:
            inner.append(_esc_text(el.text))
        for child in el:
            inner.append(element(child))
            if text_here and child.tail:
                inner.append(_esc_text(child.tail))
        body = "".join(inner)
        a = attrs(el, False)
        return f"<{name}{a}>{body}</{name}>" if body else f"<{name}{a}/>"

    inner = "".join(element(child) for child in root)
    return f"<g{attrs(root, True)}>{inner}</g>"


def check_fragment(fragment: str, prefix: str | None, where: str) -> None:
    """Checks a finished drawing, as stored in the art file, against the same lists, with nothing
    forgiven: used on every build's own output, and by --check on any art file (one not made by
    this builder included). `prefix` is the class a layer's CSS must stay inside (None: no CSS)."""
    if "<?" in fragment or "<!" in fragment:
        raise ArtError(f"{where}: has a comment, a processing instruction or a CDATA section")
    try:
        root = ET.fromstring(f'<svg xmlns="{SVG_NS}">{fragment}</svg>')
    except ET.ParseError as e:
        raise ArtError(f"{where}: is not well-formed ({e})") from None

    def walk(el: ET.Element, top: bool) -> None:
        ns, name = _local(el.tag)
        if ns != SVG_NS:
            raise ArtError(f"{where}: has an element from outside SVG (<{name}>)")
        if not top:
            _check_element(name, where)
            for key, value in el.attrib.items():
                ans, aname = _local(key)
                if ans == XML_NS and aname == "space" and value in ("preserve", "default"):
                    continue
                if ans:
                    raise ArtError(f"{where}: has a setting from outside SVG ({aname})")
                _check_attr_name(aname, where)
                if aname == "href":
                    _check_href(name, value, where)
                else:
                    _check_value(value, where)
        if name == "style" and not top:
            if len(el):
                raise ArtError(f"{where}: has elements inside its CSS")
            text = el.text or ""
            rules = _css_rules(text, where)
            # The CSS must be exactly what this builder writes: its rules joined with nothing in
            # between. A browser reads CSS differently from this checker (a /* inside a quoted string
            # is not a comment to it), so anything this checker would skip or read another way, like
            # a comment, extra spacing or a rule hidden inside one, is refused rather than trusted.
            if "".join(",".join(s) + "{" + d + "}" for s, d in rules) != text:
                raise ArtError(f"{where}: its CSS is not in the form this builder writes (a comment, spacing or "
                               "something hidden in it); build the art file with build_art.py")
            for selectors, _ in rules:
                for sel in selectors:
                    if prefix is None or not sel.startswith(f".{prefix} "):
                        raise ArtError(f'{where}: its CSS reaches outside its own layer ("{sel[:40]}")')
            return
        if name not in TEXT_ELEMENTS and (el.text or "").strip():
            raise ArtError(f"{where}: has loose text outside a text element")
        for child in el:
            walk(child, False)
            if name not in TEXT_ELEMENTS and (child.tail or "").strip():
                raise ArtError(f"{where}: has loose text outside a text element")

    walk(root, True)


def check_art(blob: bytes) -> int:
    """Every drawing in an art file, checked. Returns how many were checked; raises ArtError on the first problem."""
    try:
        art = parse(blob)
    except ArtError:
        raise
    except Exception as e:  # a file not made by this builder can be broken in any way
        raise ArtError(f"art file: can't be read ({type(e).__name__})") from None
    names = [layer["name"].lower() for layer in art["layers"]]
    if len(set(names)) != len(names):
        raise ArtError("art file: two layers have the same name")
    if any(name in ("state", "revealed") for name in names):
        raise ArtError('art file: a layer is named "State" or "Revealed", which the contract adds itself')
    n = 0
    for ci, layer in enumerate(art["layers"]):
        for pi, piece in enumerate(layer["pieces"]):
            check_fragment(piece["drawing"], f"q{ci}p{pi}-", f'layer "{layer["name"]}", piece "{piece["name"]}"')
            n += 1
    if isinstance(art["unrevealed"], str):
        check_fragment(art["unrevealed"], "qu-", "the unrevealed picture")
        n += 1
    return n


# ------------------------------------------------------------------------------ PNG layers

def png_size(data: bytes, where: str) -> tuple[int, int]:
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR" or len(data) < 33:
        raise ArtError(f"{where}: not a PNG file")
    w, h = struct.unpack(">II", data[16:24])
    if w == 0 or h == 0:
        raise ArtError(f"{where}: the picture has no size")
    return w, h


def png_fragment(data: bytes, canvas: tuple[float, float, float, float], where: str) -> str:
    w, h = png_size(data, where)
    x, y, cw, ch = canvas
    if abs(w / h - cw / ch) > 0.01 * (cw / ch):
        raise ArtError(f"{where}: {w}x{h} is not the same shape as the canvas ({_num(cw)}x{_num(ch)})")
    # Small pictures are pixel art: scale them up with hard edges.
    crisp = ' image-rendering="optimizeSpeed" style="image-rendering:pixelated"' if max(w, h) <= 256 else ""
    return (f'<image x="{_num(x)}" y="{_num(y)}" width="{_num(cw)}" height="{_num(ch)}" '
            f'preserveAspectRatio="none"{crisp} href="data:image/png;base64,'
            f'{base64.b64encode(data).decode()}"/>')


# ------------------------------------------------------------------------------ the combinations

class Rng:
    """Numbers from SHA-256 in counter mode, so anyone can redo the picks in any language."""

    def __init__(self, seed: bytes):
        self.seed = seed
        self.counter = 0
        self.buf = b""

    def _take(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def below(self, n: int) -> int:
        limit = (1 << 64) - (1 << 64) % n
        while True:
            x = int.from_bytes(self._take(8), "big")
            if x < limit:
                return x % n


def art_seed(source: Source) -> bytes:
    h = hashlib.sha256(b"QuantumBoys/art/v1")
    for c in source.categories:
        h.update(b"\x00C" + c.name.encode())
        for p in c.pieces:
            h.update(b"\x00P" + p.name.encode() + b"\x00" + str(p.weight).encode() + hashlib.sha256(p.data).digest())
    h.update(b"\x00R" + "\n".join(sorted(f"{a}+{b}" for a, b in source.rules)).encode())
    return h.digest()


def make_combos(source: Source, seed: bytes) -> list[tuple[int, ...]]:
    cats = source.categories
    possible = math.prod(len(c.pieces) for c in cats)
    if possible < BOYS:
        raise ArtError(f"your layers make only {possible} different Boys; 512 are needed. Add more pieces.")
    banned = {frozenset(r) for r in source.rules}
    rng = Rng(seed)
    totals = [sum(p.weight for p in c.pieces) for c in cats]

    def pick(ci: int) -> int:
        r = rng.below(totals[ci])
        for pi, p in enumerate(cats[ci].pieces):
            if r < p.weight:
                return pi
            r -= p.weight
        raise AssertionError

    seen: set[tuple[int, ...]] = set()
    combos: list[tuple[int, ...]] = []
    attempts = 0
    while len(combos) < BOYS:
        attempts += 1
        if attempts > MAX_ATTEMPTS:
            raise ArtError(f"only {len(combos)} different Boys could be made after {MAX_ATTEMPTS} tries; "
                           "add more pieces, make rare pieces less rare, or loosen rules.txt")
        combo = tuple(pick(ci) for ci in range(len(cats)))
        if combo in seen:
            continue
        chosen = list(enumerate(combo))
        if any(frozenset((a, b)) in banned for i, a in enumerate(chosen) for b in chosen[i + 1:]):
            continue
        seen.add(combo)
        combos.append(combo)
    return combos


# ------------------------------------------------------------------------------ the file

def pack(source: Source, combos: list[tuple[int, ...]], viewbox: str, unrevealed: bytes | str | None,
         stand_in: bool) -> bytes:
    """See the format in parse()."""
    cats = source.categories
    C = len(cats)
    pool = bytearray()
    base = HEADER + C * ENTRY + sum(len(c.pieces) for c in cats) * ENTRY + BOYS * C

    def put(b: bytes) -> tuple[int, int]:
        off = base + len(pool)
        pool.extend(b)
        return off, len(b)

    vb = put(viewbox.encode())
    cat_entries = []
    var_entries = []
    var_table = HEADER + C * ENTRY
    for c in cats:
        name = put(c.name.encode())
        cat_entries.append(struct.pack(">IIII", name[0], name[1], len(c.pieces), var_table))
        for p in c.pieces:
            pn = put(p.name.encode())
            fr = put(p.fragment.encode())
            var_entries.append(struct.pack(">IIII", pn[0], pn[1], fr[0], fr[1]))
        var_table += len(c.pieces) * ENTRY
    flags = FLAG_STAND_IN if stand_in else 0
    if unrevealed is None:
        flags |= FLAG_MIST
        most_common = bytes(max(range(len(c.pieces)), key=lambda i: (c.pieces[i].weight, -i)) for c in cats)
        un = put(most_common)
    else:
        un = put(unrevealed.encode() if isinstance(unrevealed, str) else unrevealed)
    combo_off = HEADER + C * ENTRY + len(var_entries) * ENTRY
    header = MAGIC + struct.pack(">IIIIIIIII", flags, C, BOYS, vb[0], vb[1], un[0], un[1], HEADER, combo_off)
    combos_bytes = b"".join(bytes(c) for c in combos)
    blob = header + b"".join(cat_entries) + b"".join(var_entries) + combos_bytes + bytes(pool)
    assert len(header) == HEADER and HEADER + C * ENTRY + len(var_entries) * ENTRY + len(combos_bytes) == base
    return blob


def parse(blob: bytes) -> dict:
    """Reads art.bin back, the way the contract does. Layout (big-endian):

        0   "QBA1"
        4   flags          1: stand-in art; 2: no unrevealed picture (the "unrevealed" field is
                           then one combination, drawn blurred)
        8   C              layers
        12  N              combinations (512)
        16  viewBox        offset, length
        24  unrevealed     offset, length
        32  layer table    offset; C entries of 16 bytes: name offset, name length, pieces, piece table
        36  combinations   offset; N x C bytes, each a piece number in its layer
        piece tables: 16 bytes a piece: name offset, name length, drawing offset, drawing length
        then the text: names, drawings (SVG fragments), the viewBox, the unrevealed picture.
    """
    def u32(off: int) -> int:
        return struct.unpack(">I", blob[off:off + 4])[0]

    def text(off: int, n: int) -> str:
        if off + n > len(blob):
            raise ArtError("art.bin: a field runs past the end")
        return blob[off:off + n].decode()

    if blob[:4] != MAGIC:
        raise ArtError("art.bin: not an art file")
    flags, C, N = u32(4), u32(8), u32(12)
    layers = []
    for c in range(C):
        e = u32(32) + c * ENTRY
        no, nl, count, table = u32(e), u32(e + 4), u32(e + 8), u32(e + 12)
        pieces = []
        for v in range(count):
            pe = table + v * ENTRY
            pieces.append({"name": text(u32(pe), u32(pe + 4)), "drawing": text(u32(pe + 8), u32(pe + 12))})
        layers.append({"name": text(no, nl), "pieces": pieces})
    co = u32(36)
    combos = [tuple(blob[co + i * C: co + (i + 1) * C]) for i in range(N)]
    un_off, un_len = u32(24), u32(28)
    return {
        "flags": flags,
        "viewBox": text(u32(16), u32(20)),
        "layers": layers,
        "combos": combos,
        "unrevealed": tuple(blob[un_off:un_off + un_len]) if flags & FLAG_MIST else text(un_off, un_len),
    }


# ------------------------------------------------------------------------------ build

def build(src: Path, out: Path) -> dict:
    source = read_source(src)
    stand_in = False

    # The canvas: every SVG layer's viewBox, which must agree; with only PNGs, the PNG size.
    files = [(p.path, p.data) for c in source.categories for p in c.pieces]
    if source.unrevealed:
        files.append((source.unrevealed, source.unrevealed.read_bytes()))
    svgs = [(f, d) for f, d in files if f.suffix.lower() == ".svg"]
    pngs = [(f, d) for f, d in files if f.suffix.lower() == ".png"]
    stand_in = any(STAND_IN_MARK in d for _, d in files)
    if svgs:
        canvas = svg_viewbox(svgs[0][1], str(svgs[0][0]))
        for f, d in svgs[1:]:
            vb = svg_viewbox(d, str(f))
            if any(abs(a - b) > 1e-6 for a, b in zip(vb, canvas)):
                raise ArtError(f"{f}: canvas {' '.join(map(_num, vb))} differs from {svgs[0][0].name}'s "
                               f"{' '.join(map(_num, canvas))}; every layer must use the same canvas")
    else:
        w, h = png_size(pngs[0][1], str(pngs[0][0]))
        canvas = (0.0, 0.0, float(w), float(h))
        for f, d in pngs[1:]:
            if png_size(d, str(f)) != (w, h):
                raise ArtError(f"{f}: {png_size(d, str(f))} differs from {pngs[0][0].name}'s {(w, h)}; "
                               "every layer must be the same size")
    viewbox = " ".join(_num(v) for v in canvas)

    def fragment(path: Path, data: bytes, prefix: str) -> str:
        if path.suffix.lower() == ".svg":
            return svg_fragment(data, prefix, str(path))
        return png_fragment(data, canvas, str(path))

    for ci, c in enumerate(source.categories):
        for pi, p in enumerate(c.pieces):
            p.fragment = fragment(p.path, p.data, f"q{ci}p{pi}-")
    unrevealed = fragment(source.unrevealed, source.unrevealed.read_bytes(), "qu-") if source.unrevealed else None

    seed = art_seed(source)
    combos = make_combos(source, seed)
    blob = pack(source, combos, viewbox, unrevealed, stand_in)

    # Read it back the way the contract will, and compare.
    back = parse(blob)
    assert back["combos"] == combos and back["viewBox"] == viewbox and back["flags"] & FLAG_STAND_IN == stand_in
    for c, lc in zip(source.categories, back["layers"]):
        assert lc["name"] == c.name and [p["name"] for p in lc["pieces"]] == [p.name for p in c.pieces]
        assert [p["drawing"] for p in lc["pieces"]] == [p.fragment for p in c.pieces]
    check_art(blob)  # the strict check a hand-made file would get: this builder's output must pass it

    counts = [[0] * len(c.pieces) for c in source.categories]
    for combo in combos:
        for ci, pi in enumerate(combo):
            counts[ci][pi] += 1
    sizes = [sum(len(source.categories[ci].pieces[pi].fragment.encode()) for ci, pi in enumerate(combo)) for combo in combos]
    largest = max(range(BOYS), key=lambda i: sizes[i])
    chunks = -(-len(blob) // CHUNK)
    store_gas = len(blob) * 216 + chunks * 53_000  # code deposit + calldata, plus each transaction's base cost

    manifest = {
        "format": "QBA1",
        "file": "art.bin",
        "bytes": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "standIn": stand_in,
        "source": str(src),
        "seed": seed.hex(),
        "viewBox": viewbox,
        "unrevealed": source.unrevealed.name if source.unrevealed else "the most common Boy, blurred",
        "dataContracts": chunks,
        "storeGasAbout": store_gas,
        "largestBoy": {"combination": largest, "drawingBytes": sizes[largest]},
        "layers": [
            {"name": c.name, "pieces": [
                {"name": p.name, "weight": p.weight, "count": counts[ci][pi], "drawingBytes": len(p.fragment.encode()),
                 "file": p.path.name}
                for pi, p in enumerate(c.pieces)]}
            for ci, c in enumerate(source.categories)],
        "rules": [[f"{source.categories[a[0]].name}/{source.categories[a[0]].pieces[a[1]].name}",
                   f"{source.categories[b[0]].name}/{source.categories[b[0]].pieces[b[1]].name}"] for a, b in source.rules],
        "combinations": [[source.categories[ci].pieces[pi].name for ci, pi in enumerate(combo)] for combo in combos],
    }

    out.mkdir(parents=True, exist_ok=True)
    (out / "art.bin").write_bytes(blob)
    (out / "art.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    lines = [f"Quantum Boys art: {len(blob):,} bytes{' (STAND-IN ART)' if stand_in else ''}",
             f"stored in {chunks} data contract{'s' if chunks != 1 else ''}, about {store_gas:,} gas", ""]
    for ci, c in enumerate(source.categories):
        lines.append(c.name)
        for pi, p in enumerate(c.pieces):
            lines.append(f"  {p.name:<32} weight {p.weight:>5}   {counts[ci][pi]:>4} Boys  {counts[ci][pi] / BOYS:6.1%}")
        lines.append("")
    (out / "rarity.txt").write_text("\n".join(lines), encoding="utf-8")
    return manifest


def main(argv: list[str]) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Build the Quantum Boys art file from layer folders.")
    ap.add_argument("--stand-in", action="store_true", help="build the stand-in art (art/standin)")
    ap.add_argument("--src", type=Path, help="the layer folder (default art/layers)")
    ap.add_argument("--out", type=Path, default=here / "build", help="where to write (default art/build)")
    ap.add_argument("--check", type=Path, metavar="ART_FILE",
                    help="build nothing: check every drawing in an art file (for example art/build/art.bin, "
                         "or the bytes read back from the chain) against the lists of what a drawing may contain")
    args = ap.parse_args(argv)
    if args.check:
        try:
            n = check_art(args.check.read_bytes())
        except OSError as e:
            print(f"art: {args.check}: {e.strerror}", file=sys.stderr)
            return 1
        except ArtError as e:
            print(f"art: {args.check}: {e}", file=sys.stderr)
            return 1
        print(f"{args.check}: {n} drawings checked: only still SVG shapes and embedded pictures, "
              "nothing that runs code or loads another file")
        return 0
    src = args.src or (here / "standin" if args.stand_in else here / "layers")
    try:
        m = build(src, args.out)
    except ArtError as e:
        print(f"art: {e}", file=sys.stderr)
        return 1
    print(f"wrote {args.out / 'art.bin'}: {m['bytes']:,} bytes, {len(m['layers'])} layers, 512 different Boys")
    print(f"  stored on Ethereum in {m['dataContracts']} data contract(s), about {m['storeGasAbout']:,} gas")
    print(f"  the biggest Boy draws {m['largestBoy']['drawingBytes']:,} bytes of layers")
    print(f"  rarity: {args.out / 'rarity.txt'}")
    if m["standIn"]:
        print("  STAND-IN ART: the deploy script refuses it on mainnet")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
