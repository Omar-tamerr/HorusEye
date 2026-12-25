#!/usr/bin/env python3
"""
Generate docs/assets/og-dashboard.png — the 1200x630 link-preview card that
LinkedIn, X, Slack and Medium show when someone shares the website.

Dev-only dependency: Pillow (``pip install pillow``). Uses Segoe UI on Windows
and falls back to DejaVu fonts elsewhere.

    python scripts/make_og_image.py
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets" / "og-dashboard.png"
W, H = 1200, 630

BG, LINE = (11, 11, 13), (46, 46, 54)
FG, MUTED = (242, 242, 245), (175, 175, 185)
GOLD, RED, RED2 = (192, 154, 60), (228, 0, 43), (255, 45, 82)

_DIRS = [Path("C:/Windows/Fonts"), Path("/usr/share/fonts/truetype/dejavu"),
         Path("/usr/share/fonts/dejavu"), Path("/Library/Fonts")]


def font(names, size):
    for name in names:
        for d in _DIRS:
            if (d / name).exists():
                return ImageFont.truetype(str(d / name), size)
    return ImageFont.load_default()


BOLD = ["segoeuib.ttf", "DejaVuSans-Bold.ttf"]
SEMI = ["seguisb.ttf", "DejaVuSans-Bold.ttf"]
REG = ["segoeui.ttf", "DejaVuSans.ttf"]


def quad(p0, p1, p2, n=48):
    pts = []
    for i in range(n + 1):
        t = i / n
        pts.append(((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
                    (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1]))
    return pts


def eye(draw, ox, oy, s, col, w):
    """The same stylized Eye of Horus as the website/explorer SVG logo."""
    P = lambda x, y: (ox + x * s, oy + y * s)  # noqa: E731
    segs = [
        quad(P(2, 9), P(32, -7), P(62, 9)),
        quad(P(5, 20), P(32, 1), P(59, 20)) + quad(P(59, 20), P(32, 36), P(5, 20))[1:],
        [P(29, 29), P(26.5, 40)],
        quad(P(39, 28), P(45, 39), P(53, 34)) + quad(P(53, 34), P(57, 31), P(53, 28))[1:],
    ]
    for pts in segs:
        draw.line(pts, fill=col, width=w, joint="curve")
        for x, y in (pts[0], pts[-1]):
            draw.ellipse([x - w / 2, y - w / 2, x + w / 2, y + w / 2], fill=col)
    cx, cy = P(32, 19)
    r = 7 * s
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=col)


def glow(img, box, color, alpha, blur):
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(layer).ellipse(box, fill=color + (alpha,))
    layer = layer.filter(ImageFilter.GaussianBlur(blur))
    img.alpha_composite(layer)


def pill(draw, x, y, text, fnt, fg, border, fill):
    tw = draw.textlength(text, font=fnt)
    w, h = tw + 28, 34
    draw.rounded_rectangle([x, y, x + w, y + h], radius=17, fill=fill, outline=border, width=2)
    draw.text((x + 14, y + 5), text, font=fnt, fill=fg)
    return w


def main():
    img = Image.new("RGBA", (W, H), BG + (255,))
    glow(img, [-120, -200, 620, 420], RED, 70, 110)
    d = ImageDraw.Draw(img)
    eye(d, 64, 48, 1.05, GOLD, 4)
    f_brand = font(BOLD, 38)
    d.text((146, 44), "Horus", font=f_brand, fill=FG)
    d.text((146 + d.textlength("Horus", font=f_brand), 44), "Eye", font=f_brand, fill=RED2)
    f_title = font(BOLD, 53)
    for i, (text, col) in enumerate([("See who can", FG), ("take over", FG), ("your domain.", FG), ("Then stop it.", RED2)]):
        d.text((62, 134 + i * 64), text, font=f_title, fill=col)
    f_desc = font(REG, 25)
    for i, text in enumerate(["Drop a SharpHound zip on a", "dashboard on your computer.", "No database. No Docker."]):
        d.text((64, 414 + i * 35), text, font=f_desc, fill=MUTED)
    pill(d, 64, 544, "Free and open source", font(SEMI, 20), GOLD, (90, 72, 32), (30, 25, 15))

    # The Overview page, cut to the part that is readable at preview size.
    shot = Image.open(ROOT / "docs" / "assets" / "dashboard-overview.png").convert("RGB")
    shot = shot.crop((262, 90, 1150, 924))
    w = 700
    shot = shot.resize((w, round(shot.height * w / shot.width)), Image.LANCZOS)
    x, y = 470, 58
    mask = Image.new("L", shot.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, shot.width - 1, shot.height - 1], radius=16, fill=255)
    glow(img, [x + 60, y + 80, W, H], RED, 60, 60)
    img.paste(shot, (x, y), mask)
    ImageDraw.Draw(img).rounded_rectangle([x, y, x + shot.width - 1, y + shot.height - 1], radius=16, outline=LINE, width=2)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").save(OUT, "PNG", optimize=True)
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KB, {W}x{H})")


if __name__ == "__main__":
    main()
