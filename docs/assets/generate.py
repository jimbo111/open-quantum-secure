#!/usr/bin/env python3
"""Regenerate the README's self-hosted SVG assets.

Usage (from the repository root):

    python3 docs/assets/generate.py

Outputs, all written next to this script:

    hero-dark.svg, hero-light.svg  animated banner (lattice + qubit motif)
    demo-terminal.svg              animated terminal replaying demo-scan.ansi
    badges/*.svg                   static flat badges (no third-party service)

The terminal replays demo-scan.ansi byte for byte (ANSI colours are mapped
to CSS classes, long lines are soft-wrapped the way a terminal of COLS
columns would wrap them). To refresh it, re-capture a real run:

    REPO=$PWD
    go build -o /tmp/oqs ./cmd/oqs-scanner
    mkdir -p /tmp/myapp/deploy
    #   deploy/nginx.conf: ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve
    #   X25519:prime256v1; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:...
    #   deploy/server.key: openssl genrsa 2048
    # A minimal PATH hides any locally installed external engines, so the
    # capture shows only the embedded defaults, as the README caption says.
    (cd /tmp/myapp && env PATH=/usr/bin:/bin /tmp/oqs scan --path . \
        > "$REPO/docs/assets/demo-scan.ansi" 2>&1)

GitHub renders SVGs referenced from <img> without scripts, external
resources or web fonts, so everything here is pure SVG + CSS @keyframes.
Every animation is switched off under prefers-reduced-motion.
"""

import html
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))

MONO = ("ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', "
        "'DejaVu Sans Mono', monospace")
SANS = ("-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, "
        "'Noto Sans', 'DejaVu Sans', sans-serif")

REDUCED_MOTION = """
@media (prefers-reduced-motion: reduce) {
  * { animation: none !important; }
}"""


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

PALETTES = {
    "dark": dict(
        bg0="#0a0f1f", bg1="#151038", bg2="#08293a",
        title0="#5eead4", title1="#a78bfa", title2="#f0abfc",
        text="#e6edf3", muted="#9aa4b2", dot="#7dd3fc", line="#38bdf8",
        chip_bg="#ffffff", chip_bg_op="0.06", chip_stroke="#7dd3fc",
        chip_text="#c9e8ff", sphere="#a78bfa", vec="#f0abfc", beam="#5eead4",
        warn="#fb7185", ok="#4ade80",
    ),
    "light": dict(
        bg0="#f8faff", bg1="#efeaff", bg2="#e3f5fb",
        title0="#0f766e", title1="#6d28d9", title2="#a21caf",
        text="#0f172a", muted="#475569", dot="#0369a1", line="#0284c7",
        chip_bg="#ffffff", chip_bg_op="0.75", chip_stroke="#7c3aed",
        chip_text="#3b0764", sphere="#7c3aed", vec="#c026d3", beam="#0d9488",
        warn="#e11d48", ok="#15803d",
    ),
}


def hero(theme):
    p = PALETTES[theme]
    W, H = 1280, 400
    out = []
    out.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'viewBox="0 0 {W} {H}" role="img" '
        f'aria-labelledby="t d">\n'
        '<title id="t">Open Quantum Secure</title>\n'
        '<desc id="d">Find your quantum-vulnerable crypto. Plan the '
        'migration. Animated lattice and qubit banner.</desc>\n')
    out.append(f"""<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="{p['bg0']}"/>
    <stop offset="0.55" stop-color="{p['bg1']}"/>
    <stop offset="1" stop-color="{p['bg2']}"/>
  </linearGradient>
  <linearGradient id="title" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="{p['title0']}"/>
    <stop offset="0.5" stop-color="{p['title1']}"/>
    <stop offset="1" stop-color="{p['title2']}"/>
  </linearGradient>
  <linearGradient id="beam" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="{p['beam']}" stop-opacity="0"/>
    <stop offset="0.5" stop-color="{p['beam']}" stop-opacity="0.22"/>
    <stop offset="1" stop-color="{p['beam']}" stop-opacity="0"/>
  </linearGradient>
  <radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
    <stop offset="0" stop-color="{p['sphere']}" stop-opacity="0.35"/>
    <stop offset="1" stop-color="{p['sphere']}" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="fade" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="#fff" stop-opacity="0"/>
    <stop offset="0.45" stop-color="#fff" stop-opacity="0.25"/>
    <stop offset="1" stop-color="#fff" stop-opacity="1"/>
  </linearGradient>
  <mask id="latticeMask"><rect width="{W}" height="{H}" fill="url(#fade)"/></mask>
  <clipPath id="card"><rect width="{W}" height="{H}" rx="24"/></clipPath>
</defs>
<style>
  .dot {{ fill: {p['dot']}; opacity: .28; animation: pulse 4.8s ease-in-out infinite; }}
  .edge {{ stroke: {p['line']}; stroke-width: 1; opacity: .16; }}
  .sv {{ stroke: {p['warn']}; stroke-width: 2.5; fill: none; stroke-linecap: round;
         stroke-dasharray: 140; stroke-dashoffset: 140; animation: draw 6s ease-in-out infinite; }}
  .beam {{ animation: sweep 7s cubic-bezier(.45,.05,.55,.95) infinite; }}
  .vec {{ transform-origin: 1040px 196px; animation: spin 9s linear infinite; }}
  .ring {{ transform-origin: 1040px 196px; animation: tilt 9s ease-in-out infinite; }}
  .title {{ font: 800 66px {SANS}; fill: url(#title); letter-spacing: -1px; }}
  .tag {{ font: 600 26px {SANS}; fill: {p['text']}; }}
  .sub {{ font: 400 17px {SANS}; fill: {p['muted']}; }}
  .cmd {{ font: 500 17px {MONO}; fill: {p['muted']}; }}
  .cmd .b {{ fill: {p['ok']}; }}
  .chip rect {{ fill: {p['chip_bg']}; fill-opacity: {p['chip_bg_op']}; stroke: {p['chip_stroke']}; stroke-opacity: .55; }}
  .chip text {{ font: 600 14px {SANS}; fill: {p['chip_text']}; }}
  .rise {{ opacity: 0; animation: rise .9s ease-out forwards; }}
  .caret {{ fill: {p['ok']}; animation: blink 1.1s steps(1) infinite; }}
  @keyframes pulse {{ 0%,100% {{ opacity: .18; }} 50% {{ opacity: .7; }} }}
  @keyframes draw {{ 0%,15% {{ stroke-dashoffset: 140; opacity: 0; }}
                    35%,70% {{ stroke-dashoffset: 0; opacity: .9; }}
                    90%,100% {{ stroke-dashoffset: 0; opacity: 0; }} }}
  @keyframes sweep {{ 0% {{ transform: translateX(-320px); }} 100% {{ transform: translateX({W + 40}px); }} }}
  @keyframes spin {{ from {{ transform: rotate(0deg); }} to {{ transform: rotate(360deg); }} }}
  @keyframes tilt {{ 0%,100% {{ transform: scaleY(1); }} 50% {{ transform: scaleY(.55); }} }}
  @keyframes rise {{ from {{ opacity: 0; transform: translateY(10px); }} to {{ opacity: 1; transform: none; }} }}
  @keyframes blink {{ 50% {{ opacity: 0; }} }}
  @media (prefers-reduced-motion: reduce) {{
    * {{ animation: none !important; }}
    .rise {{ opacity: 1; }}
    .sv {{ stroke-dashoffset: 0; opacity: .9; }}
    .beam {{ display: none; }}
  }}
</style>
""")
    out.append('<g clip-path="url(#card)">\n')
    out.append(f'<rect width="{W}" height="{H}" fill="url(#bg)"/>\n')

    # A skewed 2-D lattice: basis b1 = (64, 0), b2 = (32, 44). Lattices are
    # the hard problem underneath ML-KEM and ML-DSA.
    b1, b2 = (64, 0), (32, 44)
    pts = {}
    for j in range(-1, 11):
        for i in range(-6, 22):
            x = 380 + i * b1[0] + j * b2[0]
            y = -8 + i * b1[1] + j * b2[1]
            if 360 <= x <= W + 20 and -10 <= y <= H + 10:
                pts[(i, j)] = (x, y)
    lat = ['<g mask="url(#latticeMask)">']
    for (i, j), (x, y) in pts.items():
        for di, dj in ((1, 0), (0, 1)):
            q = pts.get((i + di, j + dj))
            if q:
                lat.append(f'<line class="edge" x1="{x}" y1="{y}" x2="{q[0]}" y2="{q[1]}"/>')
    for n, ((i, j), (x, y)) in enumerate(sorted(pts.items())):
        delay = ((i * 7 + j * 3) % 12) * 0.4
        lat.append(f'<circle class="dot" cx="{x}" cy="{y}" r="2.6" style="animation-delay:{delay:.1f}s"/>')
    lat.append('</g>')
    out.append("\n".join(lat) + "\n")

    # "Shortest vector" highlight between two lattice points, bottom right.
    a, b = pts.get((10, 7)), pts.get((9, 8))
    if a and b:
        out.append(f'<path class="sv" d="M{a[0]} {a[1]} L{b[0]} {b[1]}"/>\n')
        for q in (a, b):
            out.append(f'<circle cx="{q[0]}" cy="{q[1]}" r="4.5" fill="{p["warn"]}" opacity=".85"/>\n')

    # Scan beam.
    out.append(f'<rect class="beam" x="0" y="0" width="260" height="{H}" fill="url(#beam)"/>\n')

    # Bloch-sphere qubit.
    cx, cy, r = 1040, 196, 104
    out.append(f'<circle cx="{cx}" cy="{cy}" r="{r + 70}" fill="url(#glow)"/>\n')
    out.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{p["sphere"]}" stroke-width="2" opacity=".8"/>\n')
    out.append(f'<g class="ring"><ellipse cx="{cx}" cy="{cy}" rx="{r}" ry="30" fill="none" '
               f'stroke="{p["sphere"]}" stroke-width="1.5" stroke-dasharray="5 6" opacity=".7"/></g>\n')
    out.append(f'<line x1="{cx}" y1="{cy - r - 12}" x2="{cx}" y2="{cy + r + 12}" stroke="{p["muted"]}" '
               f'stroke-width="1" stroke-dasharray="3 5" opacity=".6"/>\n')
    out.append(f'<text x="{cx + 10}" y="{cy - r - 16}" class="sub">|0⟩</text>\n')
    out.append(f'<text x="{cx + 10}" y="{cy + r + 30}" class="sub">|1⟩</text>\n')
    out.append(f'<g class="vec"><line x1="{cx}" y1="{cy}" x2="{cx + 62}" y2="{cy - 78}" stroke="{p["vec"]}" '
               f'stroke-width="3.5" stroke-linecap="round"/>'
               f'<circle cx="{cx + 62}" cy="{cy - 78}" r="7" fill="{p["vec"]}"/></g>\n')
    out.append(f'<circle cx="{cx}" cy="{cy}" r="4" fill="{p["text"]}"/>\n')

    # Text block.
    out.append('<g class="rise" style="animation-delay:.1s">'
               '<text x="72" y="132" class="title">Open Quantum Secure</text></g>\n')
    out.append('<g class="rise" style="animation-delay:.35s">'
               '<text x="74" y="182" class="tag">Find your quantum-vulnerable crypto. '
               'Plan the migration.</text></g>\n')
    out.append('<g class="rise" style="animation-delay:.6s">'
               '<text x="74" y="218" class="sub">Code · configs · keys · binaries · '
               'live TLS/SSH · Zeek/Suricata logs  →  CBOM, readiness score, '
               'PQC fixes</text></g>\n')
    out.append('<g class="rise" style="animation-delay:.85s">'
               '<text x="74" y="262" class="cmd"><tspan class="b">$</tspan> '
               'oqs-scanner scan --path .</text>'
               '<rect class="caret" x="356" y="248" width="9" height="18"/></g>\n')

    chips = ["CycloneDX 1.7 CBOM", "FIPS 203 · 204 · 205",
             "7 compliance frameworks", "Single Go binary · runs locally"]
    x = 74
    out.append('<g class="rise" style="animation-delay:1.1s">\n')
    for c in chips:
        w = int(len(c) * 7.4 + 30)
        out.append(f'<g class="chip"><rect x="{x}" y="296" width="{w}" height="34" rx="17"/>'
                   f'<text x="{x + w / 2:.1f}" y="318" text-anchor="middle">{esc(c)}</text></g>\n')
        x += w + 12
    out.append('</g>\n')
    out.append('</g>\n</svg>\n')
    return "".join(out)


# --------------------------------------------------------------------------
# Terminal demo
# --------------------------------------------------------------------------

ANSI = re.compile(r"\x1b\[([0-9;]*)m")
COLS = 150
CYCLE = 20.0          # seconds for one full loop
CMD = "oqs-scanner scan --path ."
PROMPT = "/tmp/myapp $"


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
    padx, top = 22, 46
    W = int(COLS * cw + padx * 2 + 4)
    rows = len(lines) + 3          # prompt + output + final prompt
    H = top + rows * lh + 22

    keyframes, used = [], {}

    def appear(t):
        """Class that makes an element visible from t (s) until the loop fade."""
        key = round(t, 2)
        if key not in used:
            name = f"a{len(used)}"
            pc = key / CYCLE * 100
            keyframes.append(
                f"@keyframes {name}{{0%,{pc:.2f}%{{opacity:0}}"
                f"{pc + 0.01:.2f}%,95%{{opacity:1}}98%,100%{{opacity:0}}}}"
                f".{name}{{animation:{name} {CYCLE}s linear infinite}}")
            used[key] = name
        return used[key]

    body = []
    y = top + lh
    # Prompt + typed command, one tspan per keystroke.
    t0, per = 0.7, 0.07
    typed = "".join(f'<tspan class="cmd {appear(t0 + i * per)}">{esc(ch)}</tspan>'
                    for i, ch in enumerate(CMD))
    body.append(f'<text x="{padx}" y="{y}"><tspan class="g bd">{PROMPT}</tspan> {typed}</text>')
    t_typed = t0 + len(CMD) * per
    start_x = padx + (len(PROMPT) + 1) * cw
    keyframes.append(
        "@keyframes cur{"
        f"0%,{t0 / CYCLE * 100:.2f}%{{transform:translateX(0);opacity:1;"
        f"animation-timing-function:steps({len(CMD)},end)}}"
        f"{t_typed / CYCLE * 100:.2f}%{{transform:translateX({len(CMD) * cw:.1f}px);opacity:1}}"
        f"{(t_typed + 0.6) / CYCLE * 100:.2f}%,100%{{transform:translateX({len(CMD) * cw:.1f}px);opacity:0}}}}"
        f".cur{{animation:cur {CYCLE}s linear infinite}}")
    body.append(f'<rect class="cur caret" x="{start_x:.1f}" y="{y - fs + 1}" width="{cw:.1f}" height="{fs + 3}"/>')

    # Output, revealed line by line.
    t = t_typed + 0.6
    for idx, ln in enumerate(lines):
        y += lh
        if not ln:
            continue
        a = appear(t)
        spans = "".join(
            f'<tspan class="{c}">{esc(s)}</tspan>' if c else esc(s) for s, c in ln)
        body.append(f'<text class="{a}" x="{padx}" y="{y}">{spans}</text>')
        t += 0.22 if idx > 9 else 0.12
    y += lh * 2
    body.append(f'<g class="{appear(t + 0.3)}"><text x="{padx}" y="{y}">'
                f'<tspan class="g bd">{PROMPT}</tspan></text>'
                f'<rect class="blink" x="{start_x:.1f}" y="{y - fs + 1}" '
                f'width="{cw:.1f}" height="{fs + 3}"/></g>')

    style = f"""
text {{ font: {fs}px {MONO}; fill: #c9d1d9; white-space: pre; }}
.cmd {{ fill: #f0f6fc; }}
.r {{ fill: #ff7b72; }} .g {{ fill: #3fb950; }} .y {{ fill: #e3b341; }}
.bl {{ fill: #79c0ff; }} .dim {{ fill: #8b949e; }} .bd {{ font-weight: 700; }}
.caret, .blink {{ fill: #c9d1d9; }}
.blink {{ animation: blink 1.1s steps(1) infinite; }}
.title {{ font: 12px {SANS}; fill: #8b949e; }}
@keyframes blink {{ 50% {{ opacity: 0; }} }}
{chr(10).join(keyframes)}
@media (prefers-reduced-motion: reduce) {{
  * {{ animation: none !important; }}
  .cur {{ opacity: 0; }}
}}"""

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d" xml:space="preserve">',
        '<title id="t">oqs-scanner scan demo</title>',
        '<desc id="d">Animated terminal replaying a real run of oqs-scanner scan '
        '--path . on a directory with an nginx.conf and an RSA private key.</desc>',
        f"<style>{style}\n</style>",
        f'<rect width="{W}" height="{H}" rx="12" fill="#0d1117"/>',
        f'<rect x=".5" y=".5" width="{W - 1}" height="{H - 1}" rx="12" fill="none" stroke="#30363d"/>',
        f'<path d="M0 12a12 12 0 0 1 12-12h{W - 24}a12 12 0 0 1 12 12v18H0z" fill="#161b22"/>',
        '<circle cx="22" cy="15" r="6" fill="#ff5f57"/>',
        '<circle cx="42" cy="15" r="6" fill="#febc2e"/>',
        '<circle cx="62" cy="15" r="6" fill="#28c840"/>',
        f'<text class="title" x="{W / 2:.0f}" y="19" text-anchor="middle">'
        'oqs-scanner — /tmp/myapp</text>',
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
        '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{W}" height="20" rx="3"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        f'<rect width="{W}" height="20" fill="url(#s)"/></g>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2}" y="15" fill="#010101" fill-opacity=".3" textLength="{lw - 12}">{esc(label)}</text>'
        f'<text x="{lw / 2}" y="14" textLength="{lw - 12}">{esc(label)}</text>'
        f'<text x="{lw + vw / 2}" y="15" fill="#010101" fill-opacity=".3" textLength="{vw - 12}">{esc(value)}</text>'
        f'<text x="{lw + vw / 2}" y="14" textLength="{vw - 12}">{esc(value)}</text>'
        '</g></svg>\n')


BADGES = {
    "license-mit.svg": ("license", "MIT", "#2ea043"),
    "go-1.25.svg": ("go", "1.25+", "#00add8"),
    "cbom-cyclonedx-1.7.svg": ("CBOM", "CycloneDX 1.7", "#8a2be2"),
    "pqc-fips-203-204-205.svg": ("PQC", "FIPS 203 · 204 · 205", "#0f766e"),
    "sarif-2.1.0.svg": ("SARIF", "2.1.0", "#d1495b"),
}


def main():
    write("hero-dark.svg", hero("dark"))
    write("hero-light.svg", hero("light"))
    write("demo-terminal.svg", terminal())
    for name, (label, value, color) in BADGES.items():
        write(os.path.join("badges", name), badge(label, value, color))


if __name__ == "__main__":
    main()
