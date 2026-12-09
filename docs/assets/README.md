# README assets

Everything the top-level README shows is hosted in this directory. Nothing
comes from a third-party image service.

| File | What it is |
|------|------------|
| `hero-dark.svg`, `hero-light.svg` | Static banner: product name and tagline on a solid background. The README picks one with `<picture>` and `prefers-color-scheme`. |
| `demo-terminal.svg` | Static terminal showing `demo-scan.ansi`. |
| `demo-scan.ansi` | Raw output, ANSI colours included, of a real `oqs-scanner scan --path .` run on `testdata/demo-app`. |
| `testdata/demo-app/` | The demo fixture: a deliberately weak `nginx.conf` and Python file. |
| `badges/*.svg` | Static flat badges (license, Go version, CycloneDX, FIPS, SARIF). |
| `generate.py` | Regenerates all of the above from source. |

## Regenerating

```bash
python3 docs/assets/generate.py
```

To refresh the terminal demo after the CLI output changes, re-capture it from
a built binary. This needs no network:

```bash
go build -o /tmp/oqs ./cmd/oqs-scanner
python3 docs/assets/generate.py --capture /tmp/oqs
```

The terminal shows that capture verbatim and only soft-wraps lines longer than
150 columns. Which engines appear depends on what is installed on the machine
doing the capture.

## Constraints

GitHub serves README images through a proxy that renders an SVG as an image.
Scripts, external fonts and external images do not load. The files therefore
follow these rules:

- plain SVG with inline CSS, no JavaScript, no `<image>`, no `@import`, and no
  URLs except the SVG namespace;
- system font stacks only;
- no animation and no gradients;
- each file stays well under 100 KB.

Check them with:

```bash
for f in docs/assets/*.svg docs/assets/badges/*.svg; do
  python3 -c 'import sys, xml.dom.minidom; xml.dom.minidom.parse(sys.argv[1])' "$f"
done
```
