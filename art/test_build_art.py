#!/usr/bin/env python3
"""Tests for build_art.py.   python3 -I art/test_build_art.py"""

import importlib.util
import itertools
import sys

sys.dont_write_bytecode = True  # no __pycache__ next to the art
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("build_art", HERE / "build_art.py")
b = importlib.util.module_from_spec(spec)
sys.modules["build_art"] = b
spec.loader.exec_module(b)
sspec = importlib.util.spec_from_file_location("make_standin", HERE / "make_standin.py")
standin = importlib.util.module_from_spec(sspec)
sspec.loader.exec_module(standin)

SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">{}</svg>'


def layers(root: Path, spec: dict) -> Path:
    """spec: {"1-Back": {"Red#3.svg": "<rect .../>", ...}, ...}; str values are SVG bodies."""
    for folder, files in spec.items():
        if folder.endswith(".txt") or folder.startswith("unrevealed"):
            (root / folder).write_bytes(files if isinstance(files, bytes) else files.encode())
            continue
        d = root / folder
        d.mkdir(parents=True)
        for name, body in files.items():
            data = body if isinstance(body, bytes) else (body if body.lstrip().startswith(("<svg", "<?xml")) else SVG.format(body)).encode()
            (d / name).write_bytes(data)
    return root


def variety(n: int = 9) -> dict:
    """Three layers of n plain pieces: n**3 Boys (729 for n = 9)."""
    return {f"{i}-L{i}": {f"P{j}#{j + 1}.svg": f'<rect x="{j}" width="{i}" height="1"/>' for j in range(n)} for i in (1, 2, 3)}


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, spec: dict) -> tuple[dict, dict]:
        src = layers(self.dir / "src", spec)
        m = b.build(src, self.dir / "out")
        return m, b.parse((self.dir / "out" / "art.bin").read_bytes())

    def refuses(self, spec: dict, words: str):
        with self.assertRaises(b.ArtError) as e:
            self.build(spec)
        self.assertIn(words, str(e.exception))

    # ---------------------------------------------------------------- the stand-in

    def test_standin_builds_512_different_boys_and_keeps_the_rules(self):
        src = self.dir / "standin"
        standin.write(src)
        m = b.build(src, self.dir / "out")
        blob = (self.dir / "out" / "art.bin").read_bytes()
        d = b.parse(blob)
        self.assertTrue(m["standIn"])
        self.assertEqual(d["flags"], b.FLAG_STAND_IN | b.FLAG_MIST)
        self.assertEqual(len(d["combos"]), 512)
        self.assertEqual(len(set(d["combos"])), 512)
        names = [tuple(c) for c in m["combinations"]]
        for combo in names:
            self.assertFalse("Halo" in combo and "Visor" in combo)
            self.assertFalse("Cap" in combo and "Tall" in combo)
        # The same files make the same bytes.
        b.build(src, self.dir / "again")
        self.assertEqual((self.dir / "again" / "art.bin").read_bytes(), blob)
        # Counts add up, and the rarity follows the weights roughly.
        for layer in m["layers"]:
            self.assertEqual(sum(p["count"] for p in layer["pieces"]), 512)
        hats = {p["name"]: p["count"] for p in m["layers"][5]["pieces"]}
        self.assertGreater(hats["None"], hats["Crown"])

    def test_changing_a_file_picks_again(self):
        src = self.dir / "standin"
        standin.write(src)
        first = b.build(src, self.dir / "a")["combinations"]
        f = src / "5-Mouth" / "Flat#35.svg"
        f.write_text(f.read_text().replace("#14161c", "#101010"))
        self.assertNotEqual(b.build(src, self.dir / "b")["combinations"], first)

    def test_real_art_is_not_flagged(self):
        m, d = self.build(variety())
        self.assertFalse(m["standIn"])
        self.assertEqual(d["flags"] & b.FLAG_STAND_IN, 0)

    # ---------------------------------------------------------------- layers stay apart

    def test_ids_and_css_stay_inside_their_layer(self):
        spec = variety()
        both = ('<defs><linearGradient id="a"><stop offset="0"/></linearGradient></defs>'
                '<style>.cls-1{fill:url(#a)} #a{opacity:1}</style>'
                '<rect class="cls-1" fill="url(#a)" style="stroke:url(\'#a\')"/><use xlink:href="#a" '
                'xmlns:xlink="http://www.w3.org/1999/xlink"/><use href="#a"/>')
        spec["1-L1"]["P0#1.svg"] = both
        spec["2-L2"]["P0#1.svg"] = both
        _, d = self.build(spec)
        one = d["layers"][0]["pieces"][0]["drawing"]
        two = d["layers"][1]["pieces"][0]["drawing"]
        self.assertIn('id="q0p0-a"', one)
        self.assertIn('id="q1p0-a"', two)
        self.assertIn('<style>.q0p0- .cls-1{fill:url(#q0p0-a)}.q0p0- #q0p0-a{opacity:1}</style>', one)
        self.assertIn('fill="url(#q0p0-a)"', one)
        self.assertIn("stroke:url(#q0p0-a)", one)
        self.assertEqual(one.count('href="#q0p0-a"'), 2)  # xlink:href became href
        self.assertNotIn("xlink", one)
        self.assertTrue(one.startswith('<g class="q0p0-">'))
        self.assertNotIn("q0p0", two)

    def test_root_settings_are_kept(self):
        spec = variety()
        spec["1-L1"]["P0#1.svg"] = ('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100" '
                                    'viewBox="0 0 100 100" fill="none" class="art"><path d="M0 0" stroke="red"/></svg>')
        _, d = self.build(spec)
        self.assertEqual(d["layers"][0]["pieces"][0]["drawing"],
                         '<g fill="none" class="q0p0- art"><path d="M0 0" stroke="red"/></g>')

    def test_text_keeps_its_words_and_editor_data_goes(self):
        spec = variety()
        spec["1-L1"]["P0#1.svg"] = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
                                    '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
                                    '<svg xmlns="http://www.w3.org/2000/svg" xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/" '
                                    'viewBox="0 0 100 100"><title>t</title><i:pgf>junk</i:pgf>'
                                    '<text x="1" i:knockout="Off">Q &amp; <tspan>B</tspan> 1 &lt; 2</text></svg>')
        _, d = self.build(spec)
        self.assertEqual(d["layers"][0]["pieces"][0]["drawing"],
                         '<g class="q0p0-"><text x="1">Q &amp; <tspan>B</tspan> 1 &lt; 2</text></g>')

    # ---------------------------------------------------------------- refusals

    def test_refuses_anything_that_runs_or_loads(self):
        cases = {
            "<script>alert(1)</script>": "<script>",
            '<rect onclick="x()"/>': "script attribute",
            '<image href="https://example.com/a.png"/>': "links to another file",
            '<rect fill="url(https://example.com/a.svg#x)"/>': "refers to another file",
            "<foreignObject/>": "<foreignObject>",
            "<style>@import url(x.css);</style>": "@-rules",
            '<a href="#x"><rect/></a>': "<a>",
            '<rect style="fill:javascript:alert(1)"/>': "javascript:",
        }
        for body, words in cases.items():
            with self.subTest(body=body):
                spec = variety()
                spec["2-L2"]["P3#4.svg"] = body
                if (self.dir / "src").exists():
                    import shutil
                    shutil.rmtree(self.dir / "src")
                self.refuses(spec, words)

    def refuses_each(self, cases: dict):
        import shutil
        for body, words in cases.items():
            with self.subTest(body=body):
                spec = variety()
                spec["2-L2"]["P3#4.svg"] = body
                shutil.rmtree(self.dir / "src", ignore_errors=True)
                self.refuses(spec, words)

    def test_refuses_elements_that_are_not_on_the_list(self):
        """Audit QB-1 (2026-12-06). A list of forbidden names let every other name through: HTML
        elements, and SVG names in other capitals, which the hover page (HTML) reads as the real thing."""
        self.refuses_each({
            '<img src="https://example.invalid/pixel.png"/>': "<img>",
            '<div><Script src="data:text/javascript,document.title=1"><g/></Script></div>': "<div>",
            "<Script>1</Script>": "<Script>",
            '<p><Iframe src="https://example.invalid/"><g/></Iframe></p>': "<p>",
            '<g><meta http-equiv="refresh" content="0;url=https://example.invalid/"/></g>': "<meta>",
            '<form action="https://example.invalid/"><input name="seed"/></form>': "<form>",
            '<A href="#x"><rect/></A>': "<A>",
            "<switch><rect/></switch>": "<switch>",
        })

    def test_refuses_settings_that_are_not_on_the_list_and_animations(self):
        """Audit QB-2. Only href, on* and url( were looked at, so src passed, and an animation could
        change a checked href after the check."""
        self.refuses_each({
            '<rect src="https://example.invalid/a.png"/>': "(src=",
            '<rect ONLOAD="x()"/>': "script attribute",
            '<image href="data:image/png;base64,AAAA"><set attributeName="href" to="https://example.invalid/b.png"/></image>': "animation",
            '<rect><animate attributeName="fill" values="red;blue" dur="1s"/></rect>': "animation",
            '<use href="https://example.invalid/a.svg#x"/>': "links to another file",
            '<use href="data:image/png;base64,AAAA"/>': "links to another file",
            '<image href="#x"/>': "links to another file",
            '<image href="data:image/svg+xml;base64,AAAA"/>': "links to another file",
            '<rect href="#x"/>': "can't have a link",
        })

    def test_refuses_other_ways_to_write_an_address(self):
        """Audit QB-3. The check looked for the letters url( only."""
        self.refuses_each({
            '<rect style="fill:u\\72l(https://example.invalid/c.svg#p)"/>': "backslash",
            '<style>.a{background:image-set("https://example.invalid/a.png" 1x)}</style><rect class="a"/>': "another file",
            '<style>.a{background:image-set("a.png" 1x)}</style><rect class="a"/>': "image-set(",
            '<rect fill="URL(a.svg#x)"/>': "another file",
            '<rect style="fill:url(a.svg#p"/>': "can't read",
            '<rect style="fill:url(/**/a.svg)"/>': "comment",
            '<rect style="fill:expression(1)"/>': "expression(",
            '<rect fill="//example.invalid/a.svg"/>': "another file",
            "<style>.a{fill:red}&lt;img src=x&gt;{}</style><rect/>": "has a <",
            "<style>.a{fill:u/**/rl(a.svg)}</style><rect/>": "another file",  # comments go first, then the check
        })

    def test_css_cannot_reach_other_layers(self):
        """Audit, hardening 1. `~ *{display:none}` became `.q0p0- ~ *{...}` and hid every later layer."""
        self.refuses_each({
            "<style>~ *{display:none}</style><rect/>": "selector",
            '<style>.a + g{display:none}</style><rect class="a"/>': "selector",
            "<style>:root{display:none}</style><rect/>": "selector",
            '<style>.a:has(~ g){display:none}</style><rect class="a"/>': "has(",
            '<style>.a:hover{display:none}</style><rect class="a"/>': "selector",
            '<style>[class]{display:none}</style><rect class="a"/>': "selector",
        })

    def test_ordinary_art_still_builds(self):
        """What design tools really export: groups, gradients, patterns, masks, clips, filters, text,
        CSS classes, inline styles, and editor leftovers (which are dropped)."""
        spec = variety()
        spec["1-L1"]["P0#1.svg"] = (
            '<defs><linearGradient id="g"><stop offset="0" stop-color="#fff"/><stop offset="1" style="stop-color:rgb(0,0,0)"/></linearGradient>'
            '<radialGradient id="h" href="#g" gradientUnits="userSpaceOnUse" gradientTransform="matrix(1 0 0 1 0 0)"/>'
            '<pattern id="p" width="4" height="4" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1"/></pattern>'
            '<clipPath id="c"><rect width="10" height="10"/></clipPath><mask id="m"><rect width="10" height="10" fill="#fff"/></mask>'
            '<filter id="f" x="-10%" y="-10%" width="120%" height="120%"><feGaussianBlur in="SourceGraphic" stdDeviation="2" result="b"/>'
            '<feColorMatrix type="matrix" values="1 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 1 0"/><feMerge><feMergeNode in="b"/></feMerge></filter>'
            '<symbol id="s" viewBox="0 0 10 10"><path d="M0 0L10 10Z"/></symbol></defs>'
            '<style>.cls-1, g > .cls-2 path{fill:url(#g);stroke:#000;transform:translate(1px,2px)}</style>'
            '<g id="Layer 1" data-name="Layer 1" aria-label="x" clip-path="url(#c)" mask="url(#m)" filter="url(#f)" opacity=".5">'
            '<rect class="cls-1" fill="url(#p)" stroke-linejoin="round" style="mix-blend-mode:multiply;fill:hsl(10,50%,50%)"/>'
            '<polygon points="0,0 1,1 2,0" fill-rule="evenodd"/><use href="#s" transform="rotate(45 5 5) scale(2)"/>'
            '<text x="1" y="2" font-family="Arial, sans-serif" font-size="12" text-anchor="middle" xml:space="preserve">Q <tspan dy="1">B</tspan></text>'
            '<image width="1" height="1" href="data:image/jpeg;base64,/9j/4AAQ//8="/></g>')
        _, d = self.build(spec)
        one = d["layers"][0]["pieces"][0]["drawing"]
        self.assertIn(".q0p0- .cls-1,.q0p0- g &gt; .cls-2 path{fill:url(#q0p0-g);", one)
        self.assertIn('<g id="q0p0-Layer 1" clip-path="url(#q0p0-c)" mask="url(#q0p0-m)" filter="url(#q0p0-f)" opacity=".5">', one)
        self.assertIn('href="data:image/jpeg;base64,/9j/4AAQ//8="', one)
        for gone in ("data-name", "aria-label"):
            self.assertNotIn(gone, one)

    # ---------------------------------------------------------------- the check of a finished art file

    def art_with(self, drawing: str) -> bytes:
        """An art file as a hand could make it: layer 0, piece 0 holds `drawing`, word for word."""
        cats = [b.Category(f"L{i}", i, [b.Piece(f"P{j}", 1, Path("x"), b"", f'<g class="q{i}p{j}-"><rect/></g>')
                                        for j in range(9)]) for i in range(3)]
        cats[0].pieces[0].fragment = drawing
        src = b.Source(cats, [], "", None)
        return b.pack(src, b.make_combos(src, b"s"), "0 0 100 100", '<rect width="100" height="100"/>', False)

    def test_check_passes_what_the_builder_makes(self):
        src = self.dir / "standin"
        standin.write(src)
        b.build(src, self.dir / "out")
        self.assertEqual(b.check_art((self.dir / "out" / "art.bin").read_bytes()), 27)  # every piece; no unrevealed picture
        self.assertEqual(b.check_art(self.art_with('<g class="q0p0-"><style>.q0p0- .a{fill:red}</style><rect class="a"/></g>')), 28)
        self.assertEqual(b.main(["--check", str(self.dir / "out" / "art.bin")]), 0)

    def test_check_refuses_a_hand_made_file(self):
        """Things this builder never writes, which only a file made another way could hold."""
        cases = {
            '<g class="q0p0-"><div><Script src="x.js"></Script></div></g>': "<div>",
            '<g class="q0p0-"><rect onload="x()"/></g>': "script attribute",
            '<g class="q0p0-"><rect src="x.png"/></g>': "(src=",
            '<g class="q0p0-"><image href="https://example.invalid/a.png"/></g>': "links to another file",
            '<g class="q0p0-"><set attributeName="href" to="x"/></g>': "animation",
            '<g class="q0p0-"><rect fill="url(a.svg#x)"/></g>': "another file",
            # HTML ends a <? ... ?> at the first >, XML at ?>: what follows would be live in the hover page
            '<g class="q0p0-"><?x a="><img src=x>"?><rect/></g>': "processing instruction",
            '<g class="q0p0-"><!-- x --><rect/></g>': "comment",
            '<g class="q0p0-"><text><![CDATA[<img src=x>]]></text></g>': "CDATA",
            '<g class="q0p0-"><style>.q1p0- path{display:none}</style></g>': "outside its own layer",
            '<g class="q0p0-"><style>path{display:none}</style></g>': "outside its own layer",
            '<g class="q0p0-"><style>.q0p0- .a{fill:red}<rect/></style></g>': "elements inside its CSS",
            '<g class="q0p0-" xmlns:x="http://www.w3.org/1999/xlink"><use x:href="https://example.invalid/"/></g>': "outside SVG",
            '<g class="q0p0-"><h:div xmlns:h="http://www.w3.org/1999/xhtml"/></g>': "outside SVG",
            '<g class="q0p0-">hello<rect/></g>': "loose text",
            '<g class="q0p0-"><rect></g>': "not well-formed",
            '<g class="q0p0-">&nbsp;</g>': "not well-formed",
        }
        for drawing, words in cases.items():
            with self.subTest(drawing=drawing):
                with self.assertRaises(b.ArtError) as e:
                    b.check_art(self.art_with(drawing))
                self.assertIn(words, str(e.exception))
        bad = self.dir / "bad.bin"
        bad.write_bytes(self.art_with('<g class="q0p0-"><div/></g>'))
        self.assertEqual(b.main(["--check", str(bad)]), 1)
        bad.write_bytes(b"QBA1" + b"\xff" * 50)
        self.assertEqual(b.main(["--check", str(bad)]), 1)
        self.assertEqual(b.main(["--check", str(self.dir / "missing.bin")]), 1)

    def test_check_refuses_css_hidden_from_it(self):
        """A browser doesn't treat /* inside a quoted string as a comment, so a rule between a
        "/*" and a "*/" is live to it and invisible to a checker that removes comments first
        (audit run 2, QB-8). The checker accepts only CSS in the exact form the builder writes."""
        hidden = {
            '.q0p0- .a{x:"/*"} g{filter:none!important} .q0p0- .b{y:"*/"}': "not in the form",
            '.q0p0- .a{x:"/*"} @font-face{src:url(https://example.invalid/f)} .q0p0- .b{y:"*/"}': "not in the form",
            ".q0p0- .a{fill:red}/* a comment */": "not in the form",
            ".q0p0- .a{fill:red} .q0p0- .b{fill:blue}": "not in the form",
            ".q0p0- .a{ fill:red }": "not in the form",
        }
        for css, words in hidden.items():
            with self.subTest(css=css):
                with self.assertRaises(b.ArtError) as e:
                    b.check_art(self.art_with(f'<g class="q0p0-"><style>{css}</style><rect class="a"/></g>'))
                self.assertIn(words, str(e.exception))
        # the same rule written the builder's way passes
        b.check_art(self.art_with('<g class="q0p0-"><style>.q0p0- .a{fill:red}.q0p0- .b{fill:blue}</style><rect class="a"/></g>'))

    def test_check_refuses_reserved_and_repeated_layer_names(self):
        for names, words in ((["L0", "State", "L2"], "State"), (["L0", "revealed", "L2"], "Revealed"),
                             (["Hat", "L1", "hat"], "same name")):
            with self.subTest(names=names):
                cats = [b.Category(n, i, [b.Piece(f"P{j}", 1, Path("x"), b"", f'<g class="q{i}p{j}-"><rect/></g>')
                                          for j in range(9)]) for i, n in enumerate(names)]
                src = b.Source(cats, [], "", None)
                blob = b.pack(src, b.make_combos(src, b"s"), "0 0 100 100", '<rect width="100" height="100"/>', False)
                with self.assertRaises(b.ArtError) as e:
                    b.check_art(blob)
                self.assertIn(words, str(e.exception))

    def test_embedded_pictures_are_fine(self):
        spec = variety()
        spec["1-L1"]["P0#1.svg"] = '<image href="data:image/png;base64,iVBORw0KGgo="/>'
        _, d = self.build(spec)
        self.assertIn('href="data:image/png;base64,iVBORw0KGgo="', d["layers"][0]["pieces"][0]["drawing"])

    def test_refuses_entities_and_other_canvases(self):
        spec = variety()
        spec["1-L1"]["P0#1.svg"] = '<!DOCTYPE svg [<!ENTITY a "b">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"/>'
        self.refuses(spec, "entities")
        self.tmp.cleanup()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        spec = variety()
        spec["3-L3"]["P1#2.svg"] = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100"/>'
        self.refuses(spec, "every layer must use the same canvas")

    def test_refuses_bad_names_and_folders(self):
        spec = variety()
        spec["1-L1"]['Say "hi"#2.svg'] = "<rect/>"
        self.refuses(spec, "no quotes")

    def test_refuses_two_folders_with_one_number(self):
        spec = variety()
        spec["1-Other"] = {"A.svg": "<rect/>"}
        self.refuses(spec, "same number")

    def test_refuses_a_bad_weight(self):
        spec = variety()
        spec["1-L1"]["Zero#0.svg"] = "<rect/>"
        self.refuses(spec, "whole number of 1 or more")

    def test_refuses_a_reserved_layer_name(self):
        spec = variety()
        spec["4-State"] = {"A.svg": "<rect/>"}
        self.refuses(spec, "taken")

    def test_refuses_too_little_variety(self):
        self.refuses(variety(7), "only 343 different Boys")

    def test_refuses_rules_that_leave_too_few(self):
        spec = variety(8)  # 512 exactly: any rule leaves too few
        spec["rules.txt"] = "L1/P0 + L2/P0\n"
        self.refuses(spec, "different Boys could be made")

    def test_rules_name_real_pieces(self):
        spec = variety()
        spec["rules.txt"] = "L1/P0 + L2/Nope\n"
        self.refuses(spec, 'no piece "Nope"')

    def test_rules_are_kept(self):
        spec = variety()
        spec["rules.txt"] = "# comment\nl1/p8 + L2/P8   # the two most common\nL3/P8 + L2/P8\n"
        m, _ = self.build(spec)
        for combo in m["combinations"]:
            self.assertFalse(combo[0] == "P8" and combo[1] == "P8")
            self.assertFalse(combo[2] == "P8" and combo[1] == "P8")

    # ---------------------------------------------------------------- pictures and the unrevealed Boy

    def test_png_only_art_takes_the_png_size(self):
        spec = {f"{i}-L{i}": {f"P{j}.png": standin.png(16, 16, {(j, i): (255, 0, 0, 255)}) for j in range(9)} for i in (1, 2, 3)}
        m, d = self.build(spec)
        self.assertEqual(d["viewBox"], "0 0 16 16")
        self.assertIn('image-rendering:pixelated', d["layers"][0]["pieces"][0]["drawing"])

    def test_png_of_another_shape_is_refused(self):
        spec = variety()
        spec["2-L2"]["Wide.png"] = standin.png(20, 10, {})
        self.refuses(spec, "not the same shape")

    def test_unrevealed_picture(self):
        spec = variety()
        spec["unrevealed.svg"] = SVG.format('<circle id="c" r="5"/>')
        m, d = self.build(spec)
        self.assertEqual(d["flags"] & b.FLAG_MIST, 0)
        self.assertEqual(d["unrevealed"], '<g class="qu-"><circle id="qu-c" r="5"/></g>')
        self.assertEqual(m["unrevealed"], "unrevealed.svg")

    def test_without_one_the_most_common_boy_is_blurred(self):
        _, d = self.build(variety())
        self.assertTrue(d["flags"] & b.FLAG_MIST)
        self.assertEqual(d["unrevealed"], (8, 8, 8))  # weight j + 1: P8 is the most common


class Rng(unittest.TestCase):
    def test_below_is_even_and_repeatable(self):
        r = b.Rng(b"seed")
        draws = [r.below(3) for _ in range(3000)]
        for v in range(3):
            self.assertAlmostEqual(draws.count(v) / 3000, 1 / 3, delta=0.04)
        r2 = b.Rng(b"seed")
        self.assertEqual([r2.below(3) for _ in range(3000)], draws)

    def test_combinations_differ(self):
        for n in (9, 12):
            cats = [b.Category(f"L{i}", i, [b.Piece(f"P{j}", 1, Path("x"), b"") for j in range(n)]) for i in range(3)]
            combos = b.make_combos(b.Source(cats, [], "", None), b"s")
            self.assertEqual(len(set(combos)), 512)
            self.assertTrue(all(c in itertools.product(range(n), repeat=3) for c in combos))


if __name__ == "__main__":
    unittest.main(verbosity=1)
