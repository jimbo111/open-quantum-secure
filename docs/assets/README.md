# README assets

Everything the top-level README shows is hosted in this directory. Nothing
comes from a third-party image service.

| File | What it is |
|------|------------|
| `hero-dark.svg`, `hero-light.svg` | Animated banner (lattice + qubit motif). The README picks one with `<picture>` and `prefers-color-scheme`. |
| `demo-terminal.svg` | Animated terminal that replays `demo-scan.ansi`. |
| `demo-scan.ansi` | Raw output, ANSI colours included, of a real `oqs-scanner scan --path .` run on a directory holding an `nginx.conf` and a 2048-bit RSA key. |
| `badges/*.svg` | Static flat badges (license, Go version, CycloneDX, FIPS, SARIF). |
| `generate.py` | Regenerates all of the above from source. |

## Regenerating

```bash
python3 docs/assets/generate.py
```

To refresh the terminal demo after the CLI output changes, capture a new run
into `demo-scan.ansi` first. The steps are in the docstring at the top of
`generate.py`. The terminal replays that capture verbatim and only soft-wraps
lines longer than 150 columns, so it cannot drift from what the CLI prints.

## Constraints

GitHub serves README images through a proxy that renders an SVG as an image.
Scripts, external fonts and external images do not load, but CSS
`@keyframes` inside the SVG still runs. The files therefore follow these rules:

- pure SVG + inline CSS, no JavaScript, no `<image>`, no `@import`, and no URLs
  except the SVG namespace;
- system font stacks only;
- every animation is disabled under `prefers-reduced-motion: reduce`, and the
  static frame you get then is the final, fully drawn state;
- each file stays well under 100 KB.

Check them with:

```bash
for f in docs/assets/*.svg docs/assets/badges/*.svg; do
  python3 -c 'import sys, xml.dom.minidom; xml.dom.minidom.parse(sys.argv[1])' "$f"
done
```
