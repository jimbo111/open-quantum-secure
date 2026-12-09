#!/usr/bin/env python3
"""Regenerate the README's self-hosted SVG assets.

Usage (from the repository root):

    python3 docs/assets/generate.py                    # rebuild the SVGs
    python3 docs/assets/generate.py --capture ./oqs    # re-capture the demo first

Outputs, all written next to this script:

    hero-dark.svg, hero-light.svg  static banner: product name and tagline
    demo-terminal.svg              static terminal showing demo-scan.ansi
    badges/*.svg                   static flat badges (no third-party service)

The terminal shows demo-scan.ansi byte for byte (ANSI colours are mapped to
CSS classes, long lines are soft-wrapped the way a terminal of COLS columns
would wrap them). --capture refreshes that file from a real run of the given
oqs-scanner binary on the checked-in fixture testdata/demo-app:

    go build -o /tmp/oqs ./cmd/oqs-scanner
    python3 docs/assets/generate.py --capture /tmp/oqs

The capture needs no network. The fixture is copied to a temporary
directory and scanned there under a pseudo-terminal (so the colours are the
ones a user sees), with HOME pointing at a scratch directory so that no
scan history is written. The temporary path is shown as ~/demo-app. Which
engines run depends on the PATH of the machine doing the capture; the
"Engines:" line of the capture says which ones did.

GitHub renders SVGs referenced from <img> without scripts, external
resources or web fonts, so everything here is plain SVG with inline CSS.
Nothing is animated.
"""

import html
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

MONO = ("ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', "
        "'DejaVu Sans Mono', monospace")
SANS = ("-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, "
        "'Noto Sans', 'DejaVu Sans', sans-serif")

def esc(s):
    return html.escape(s, quote=True)


def write(name, content):
    path = os.path.join(HERE, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"wrote {os.path.relpath(path)} ({len(content.encode())} bytes)")


# --------------------------------------------------------------------------
# Hero banner
# --------------------------------------------------------------------------

TAGLINE = "Cryptographic inventory and post-quantum migration planning"

# One solid background, one text colour, one muted colour. No effects.
PALETTES = {
    "dark": dict(bg="#0f1115", border="#27272a", text="#e4e4e7", muted="#a1a1aa"),
    "light": dict(bg="#fafafa", border="#e4e4e7", text="#18181b", muted="#52525b"),
}


def hero(theme):
    p = PALETTES[theme]
    W, H = 1280, 240
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d">\n'
        '<title id="t">Open Quantum Secure</title>\n'
        f'<desc id="d">{esc(TAGLINE)}</desc>\n'
        f'<rect x=".5" y=".5" width="{W - 1}" height="{H - 1}" rx="6" '
        f'fill="{p["bg"]}" stroke="{p["border"]}"/>\n'
        f'<text x="64" y="122" font-family="{esc(SANS)}" font-size="52" '
        f'font-weight="600" fill="{p["text"]}">Open Quantum Secure</text>\n'
        f'<text x="66" y="170" font-family="{esc(SANS)}" font-size="24" '
        f'fill="{p["muted"]}">{esc(TAGLINE)}</text>\n'
        '</svg>\n')


# --------------------------------------------------------------------------
# Terminal demo
# --------------------------------------------------------------------------

ANSI = re.compile(r"\x1b\[([0-9;]*)m")
COLS = 150
CMD = "oqs-scanner scan --path ."
SHOWN_DIR = "~/demo-app"
PROMPT = SHOWN_DIR + " $"
FIXTURE = os.path.join(HERE, "testdata", "demo-app")


def capture(binary):
    """Run `binary scan --path .` on a copy of the fixture under a pty and
    write what it printed, colours included, to demo-scan.ansi."""
    import pty

    binary = os.path.abspath(binary)
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "demo-app")
        shutil.copytree(FIXTURE, work)
        home = os.path.join(tmp, "home")
        os.mkdir(home)
        env = dict(os.environ, HOME=home, TERM="xterm-256color",
                   COLUMNS=str(COLS), LINES="60")
        env.pop("NO_COLOR", None)
        master, slave = pty.openpty()
        proc = subprocess.Popen([binary, "scan", "--path", "."], cwd=work, env=env,
                                stdin=subprocess.DEVNULL, stdout=slave, stderr=slave)
        os.close(slave)
        chunks = []
        while True:
            try:
                data = os.read(master, 65536)
            except OSError:      # EIO: the child closed the terminal
                break
            if not data:
                break
            chunks.append(data)
        os.close(master)
        proc.wait()
        real = os.path.realpath(work)
        text = b"".join(chunks).decode("utf-8", "replace").replace("\r\n", "\n")
        # Progress lines redraw themselves with a carriage return: keep the
        # final state of each line, as the terminal would show it.
        text = "\n".join(ln.rsplit("\r", 1)[-1] for ln in text.split("\n"))
        for path in (real, work):
            text = text.replace(path, SHOWN_DIR)
    if "findings" not in text:
        sys.exit(f"capture failed (exit {proc.returncode}):\n{text}")
    with open(os.path.join(HERE, "demo-scan.ansi"), "w", encoding="utf-8") as f:
        f.write(text.rstrip("\n") + "\n")
    print(f"captured demo-scan.ansi from {binary} (exit {proc.returncode})")


def parse_ansi(line):
    """Split one line into [(text, css_class)] runs."""
    runs, bold, color, pos = [], False, None, 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            runs.append((line[pos:m.start()], cls(bold, color)))
        for code in (m.group(1) or "0").split(";"):
            code = int(code or 0)
            if code == 0:
                bold, color = False, None
            elif code == 1:
                bold = True
            elif code in (31, 32, 33, 34, 90):
                color = code
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], cls(bold, color)))
    return runs


def cls(bold, color):
    names = {31: "r", 32: "g", 33: "y", 34: "bl", 90: "dim"}
    c = names.get(color, "")
    return (c + (" bd" if bold else "")).strip()


def wrap(runs, cols):
    """Soft-wrap runs at `cols` visible characters, like a terminal does."""
    lines, cur, n = [], [], 0
    for text, c in runs:
        while text:
            room = cols - n
            take, text = text[:room], text[room:]
            cur.append((take, c))
            n += len(take)
            if n >= cols:
                lines.append(cur)
                cur, n = [], 0
    lines.append(cur)
    return lines


def terminal():
    with open(os.path.join(HERE, "demo-scan.ansi"), encoding="utf-8") as f:
        raw = f.read().rstrip("\n").split("\n")
    lines = []
    for ln in raw:
        lines.extend(wrap(parse_ansi(ln), COLS))

    fs, lh, cw = 12, 17, 7.22     # font size, line height, approx glyph width
    padx, top = 22, 40
    W = int(COLS * cw + padx * 2 + 4)
    # Height is cropped to the content: the prompt line, the output, and
    # one line of padding below the last row.
    H = top + (len(lines) + 1) * lh + 12

    body = []
    y = top + lh - 4
    body.append(f'<text x="{padx}" y="{y}"><tspan class="dim">{esc(PROMPT)}</tspan> '
                f'<tspan class="cmd">{esc(CMD)}</tspan></text>')
    for ln in lines:
        y += lh
        if not ln:
            continue
        spans = "".join(
            f'<tspan class="{c}">{esc(s)}</tspan>' if c else esc(s) for s, c in ln)
        body.append(f'<text x="{padx}" y="{y}">{spans}</text>')

    style = f"""
text {{ font: {fs}px {MONO}; fill: #d4d4d8; white-space: pre; }}
.cmd {{ fill: #fafafa; }}
.r {{ fill: #f87171; }} .g {{ fill: #4ade80; }} .y {{ fill: #eab308; }}
.bl {{ fill: #60a5fa; }} .dim {{ fill: #a1a1aa; }} .bd {{ font-weight: 700; }}
.title {{ font: 12px {SANS}; fill: #a1a1aa; }}"""

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d" xml:space="preserve">',
        '<title id="t">oqs-scanner scan output</title>',
        '<desc id="d">Terminal output of a real run of oqs-scanner scan --path . '
        'on the demo fixture: an nginx.conf and a Python file.</desc>',
        f"<style>{style}\n</style>",
        f'<rect x=".5" y=".5" width="{W - 1}" height="{H - 1}" rx="6" fill="#111113" stroke="#27272a"/>',
        f'<line x1="1" y1="28.5" x2="{W - 1}" y2="28.5" stroke="#27272a"/>',
        f'<text class="title" x="{padx}" y="19">oqs-scanner, {esc(SHOWN_DIR)}</text>',
    ]
    svg += body
    svg.append("</svg>\n")
    return "\n".join(svg)


# --------------------------------------------------------------------------
# Badges
# --------------------------------------------------------------------------

def text_width(s):
    # Rough Verdana 11px advance widths; textLength pins the final width.
    narrow, wide = set("ijlrtf.,:;|!' "), set("mwMWOQGDCH%@")
    return sum(4.0 if c in narrow else 9.5 if c in wide else 7.0 for c in s)


def badge(label, value, color):
    lw, vw = int(text_width(label) + 12), int(text_width(value) + 12)
    W = lw + vw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="20" '
        f'viewBox="0 0 {W} 20" role="img" aria-label="{esc(label)}: {esc(value)}">'
        f'<title>{esc(label)}: {esc(value)}</title>'
        f'<clipPath id="r"><rect width="{W}" height="20" rx="3"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#71717a"/>'
        f'<rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        '</g>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2}" y="14" textLength="{lw - 12}">{esc(label)}</text>'
        f'<text x="{lw + vw / 2}" y="14" textLength="{vw - 12}">{esc(value)}</text>'
        '</g></svg>\n')


BADGES = {
    "license-mit.svg": ("license", "MIT", "#3f3f46"),
    "go-1.25.svg": ("go", "1.25+", "#3f3f46"),
    "cbom-cyclonedx-1.7.svg": ("CBOM", "CycloneDX 1.7", "#3f3f46"),
    "pqc-fips-203-204-205.svg": ("PQC", "FIPS 203 · 204 · 205", "#3f3f46"),
    "sarif-2.1.0.svg": ("SARIF", "2.1.0", "#3f3f46"),
}


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--capture":
        capture(sys.argv[2])
    elif len(sys.argv) != 1:
        sys.exit(__doc__)
    write("hero-dark.svg", hero("dark"))
    write("hero-light.svg", hero("light"))
    write("demo-terminal.svg", terminal())
    for name, (label, value, color) in BADGES.items():
        write(os.path.join("badges", name), badge(label, value, color))


if __name__ == "__main__":
    main()
