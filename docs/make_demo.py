"""Render docs/demo.gif from real qscan output captured in text files.

usage:
    qscan tls cloudflare.com github.com > tls.txt
    qscan repo ./my-service > repo.txt
    python docs/make_demo.py tls.txt repo.txt docs/demo.gif

Needs Pillow and a monospace TrueType font. The first one found among
FONT_CANDIDATES is used; set QSCAN_DEMO_FONT=/path/to/font.ttf to choose another.
"""
import os
import sys
from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = [
    "C:/Windows/Fonts/consola.ttf",  # Windows
    "/System/Library/Fonts/Menlo.ttc",  # macOS
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",  # Debian, Ubuntu
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",  # Fedora
    "DejaVuSansMono.ttf",  # anywhere Pillow can resolve it by name
]


def load_font(size):
    for path in [os.environ.get("QSCAN_DEMO_FONT")] + FONT_CANDIDATES:
        if not path:
            continue
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    sys.exit("no monospace font found; set QSCAN_DEMO_FONT to a .ttf file")


tls_txt, repo_txt, out = sys.argv[1:4]
FONT = load_font(14)
W, H, LH, PAD, COLS = 1440, 620, 18, 16, 182
BG, FG, DIM, PROMPT = (17, 19, 23), (220, 222, 226), (130, 136, 146), (110, 170, 255)
GREEN, RED, YELLOW = (95, 200, 120), (240, 100, 95), (230, 190, 80)


def color(line):
    l = line.lower()
    if "(hybrid)" in l or "pq preferred       yes" in l:
        return GREEN
    if "(classical)" in l and "cert[" not in l or "pq supported       no" in l or "pq preferred       no" in l:
        return RED
    if " post-quantum " in l:
        return GREEN
    if " classical " in l and "classical accepted" not in l:
        return RED
    if l.startswith("=="):
        return YELLOW
    if l.startswith("scanned") or l.startswith("location"):
        return DIM
    return FG


def frame(lines):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for i, (text, col) in enumerate(lines[-((H - 2 * PAD) // LH):]):
        d.text((PAD, PAD + i * LH), text[:COLS], font=FONT, fill=col)
    return img


def keep_tls(lines):
    # Per host: the summary lines and the handshake table; certificate rows are long, so drop them.
    return [l for l in lines if not l.strip().startswith(("cert[", "cipher suite", "chain verified", "handshakes:"))]


frames, durations = [], []
screen = []


def type_cmd(cmd):
    for i in range(0, len(cmd) + 1, 3):
        frames.append(frame(screen + [("$ " + cmd[:i] + "█", PROMPT)]))
        durations.append(45)
    screen.append(("$ " + cmd, PROMPT))
    frames.append(frame(screen))
    durations.append(500)


def show(lines, chunk=3, pause=60, hold=2600):
    for i in range(0, len(lines), chunk):
        for l in lines[i:i + chunk]:
            screen.append((l, color(l)))
        frames.append(frame(screen))
        durations.append(pause)
    durations[-1] = hold


tls = keep_tls(open(tls_txt, encoding="utf-8").read().rstrip().splitlines())
type_cmd("qscan tls cloudflare.com github.com")
show(tls, hold=4500)
screen.clear()
repo = open(repo_txt, encoding="utf-8").read().rstrip().splitlines()
repo = [l if len(l) <= COLS else l[:COLS - 1] + "…" for l in repo]
type_cmd("qscan repo ./my-service")
show(repo[:26], hold=4500)

frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
print(len(frames), "frames")
