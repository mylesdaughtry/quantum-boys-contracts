# Quantum Boys art

The art lives entirely on Ethereum. Your layer files are packed into one file (`build/art.bin`), the
deploy script stores it in data contracts, and the renderer contract draws every Boy from it. Nothing
is hosted anywhere else, and nothing can change the art after launch.

Until your art arrives, simple robot Boys made by `make_standin.py` stand in for it. The deploy
script refuses the stand-in on mainnet.

## Your to-dos

1. **Put your layer files in `art/layers/`.**
   - One folder per layer, numbered in drawing order, 1 at the back: `1-Background`, `2-Body`,
     `3-Head`, `4-Eyes`, `5-Mouth` …
   - One file per piece, named `Piece name#weight.svg` (or `.png`). A higher weight is more common:
     `Gold Eyes#5.png` is rarer than `Black Eyes#40.png`. No weight means 1.
   - Every file on the same canvas: the same SVG viewBox, or the same PNG size. Square is best.
   - A layer that some Boys don't have: add an empty piece, e.g. `None#40.svg`.
2. **Optional: `art/layers/rules.txt`**, for pieces that must never appear together, one pair a line:
   `Headwear/Halo + Eyes/Visor`
3. **Optional: `art/layers/unrevealed.svg`** (or `.png`), what every Boy shows before the reveal.
   Without it, the most common Boy is shown blurred.
4. **Build it:**
   ```bash
   python3 -I art/build_art.py
   ```
   It writes `art/build/art.bin`, `art.json` (every Boy's pieces) and `rarity.txt` (how many Boys
   get each piece), or says exactly which file to fix.
5. **Check it and look at it:**
   ```bash
   cd contracts && forge test --match-contract "ArtBuild|Previews"
   ```
   then open `contracts/previews/index.html` in a browser.

## Making good layer files

- **Keep them light.** Simple vector shapes or small pixel art. Storing costs about 216 gas a byte
  (the build prints the estimate), and the Boy with the most to draw must render within one
  transaction's gas; the check above tells you if it doesn't.
- **SVG:** turn text into outlines, embed any pictures (no links to other files), no scripts, no
  animation. In Illustrator, export with *Presentation Attributes* and without *Preserve Illustrator
  Editing Capabilities*. Ids and CSS classes are fine: each layer's are kept apart automatically.
  The build accepts only a fixed list of drawing elements and settings (shapes, groups, gradients,
  patterns, masks, clips, filters, text, embedded PNG/JPEG/GIF/WebP) and names the file and the
  thing it refused, so a file from a tool or a person you don't fully trust can't carry anything
  that runs or phones home. If it refuses something your art really needs, tell us what.
- **PNG:** pictures up to 256 pixels across are treated as pixel art and scaled up with hard edges.
- **Names:** letters, digits, spaces and simple punctuation; no quotes, `\`, `<` or `>`. The folder
  and file names become the traits on OpenSea. "State" and "Revealed" are taken.

## How it works

- **512 different Boys.** The build picks 512 different combinations of your pieces by weight,
  keeping the rules, in an order fixed by the files themselves (change any file and they are picked
  again). They are public before the sale; which Boy gets which is decided by the reveal after the
  sale, from a block hash nobody knows at mint time.
- **Dormant Boys** (not in a Seal) are drawn in grey. Their `animation_url` is a small page that shows
  the colours while you hover over it, or after you tap it. It plays on a Boy's own page on OpenSea
  and on our site; grids and wallets show the grey picture.
- **Sealed Boys** are drawn in colour, exactly as your files draw them. Nothing is added to your
  art in any state: the only effect is the grey on dormant Boys (and, only if there is no
  `unrevealed` picture, the blur before the reveal).

## Files

| File | What it is |
|---|---|
| `build_art.py` | Builds `build/` from `layers/` (or `--stand-in`: from `standin/`). `--check FILE` checks every drawing in a finished art file, including one you didn't build yourself: it accepts a layer's CSS only in the exact form this builder writes, and refuses layers named "State" or "Revealed" or two layers with one name. Standard library only. |
| `make_standin.py` | Writes the stand-in layers into `standin/`. |
| `test_build_art.py` | Tests for the build: `python3 -I art/test_build_art.py` |
| `layers/` | Your art goes here. |
| `standin/` | The stand-in layers. |
| `build/` | What the deploy script stores, and what's in it. |
