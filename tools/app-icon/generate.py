#!/usr/bin/env python3
"""Builds every app icon and in-app logo from tools/app-icon/source.png.

The source is a white glyph (padlock whose body is a speech bubble,
plus a second bubble) on a black square. The glyph is cut out as an alpha mask once and then
placed on the background each platform and appearance needs, so all
variants share the exact same shape.

Run from the repository root:  python3 tools/app-icon/generate.py
Needs Pillow.
"""
import json
import os
from PIL import Image, ImageChops, ImageDraw, ImageFilter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "tools/app-icon/source.png")
XC = os.path.join(ROOT, "pizzini/pizzini/Assets.xcassets")
RES = os.path.join(ROOT, "android/app/src/main/res")

BLACK = (0, 0, 0, 255)
WHITE = (255, 255, 255, 255)
# Tile behind the in-app logo in dark mode: iOS tertiarySystemBackground
# (dark). A pure black tile would vanish on the black dark-mode screens.
DARK_TILE = (44, 44, 46, 255)
GLYPH_HEIGHT = 0.72  # share of the canvas height (source: 0.74)


def glyph_mask():
    """Alpha mask of the glyph, tightly cropped, anti-aliasing kept."""
    lum = Image.open(SRC).convert("L")
    # Background noise sits below ~40, the glyph above ~215.
    mask = lum.point(lambda v: max(0, min(255, round((v - 40) * 255 / 175))))
    return mask.crop(mask.getbbox())


MASK = glyph_mask()


def compose(size, bg, fg=WHITE, height=GLYPH_HEIGHT, radius=0, inset=0):
    """Glyph centred on a square canvas. bg None = transparent.

    inset/radius draw the background as a rounded rectangle inside the
    canvas (macOS icon grid); the glyph scales with that rectangle.
    """
    s = size * 4  # supersample, then downscale
    canvas = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    box = s - 2 * inset * 4
    if bg is not None:
        shape = Image.new("L", (s, s), 0)
        ImageDraw.Draw(shape).rounded_rectangle(
            [inset * 4, inset * 4, s - inset * 4 - 1, s - inset * 4 - 1],
            radius=radius * 4, fill=255)
        canvas.paste(Image.new("RGBA", (s, s), bg), (0, 0), shape)
    gh = round(box * height)
    gw = round(MASK.width * gh / MASK.height)
    m = MASK.resize((gw, gh), Image.LANCZOS)
    layer = Image.new("RGBA", (gw, gh), fg)
    canvas.paste(layer, ((s - gw) // 2, (s - gh) // 2), m)
    return canvas.resize((size, size), Image.LANCZOS)


def save(img, path, opaque=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if opaque:
        img = img.convert("RGB")
    img.save(path, optimize=True)


def write_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def ios_mac():
    d = os.path.join(XC, "AppIcon.appiconset")
    for name in os.listdir(d):
        if name.endswith(".png"):
            os.remove(os.path.join(d, name))
    # iOS: one 1024 px image per appearance (Xcode "Single Size").
    save(compose(1024, BLACK), f"{d}/icon-ios-light.png", opaque=True)
    # Dark: transparent, so the system draws its dark backdrop behind
    # the white glyph (Apple's recommendation for dark icons).
    save(compose(1024, None), f"{d}/icon-ios-dark.png")
    # Tinted: opaque grayscale; the system tints it by luminance.
    save(compose(1024, BLACK), f"{d}/icon-ios-tinted.png", opaque=True)
    images = [
        {"filename": "icon-ios-light.png", "idiom": "universal",
         "platform": "ios", "size": "1024x1024"},
        {"appearances": [{"appearance": "luminosity", "value": "dark"}],
         "filename": "icon-ios-dark.png", "idiom": "universal",
         "platform": "ios", "size": "1024x1024"},
        {"appearances": [{"appearance": "luminosity", "value": "tinted"}],
         "filename": "icon-ios-tinted.png", "idiom": "universal",
         "platform": "ios", "size": "1024x1024"},
    ]
    # macOS: rounded tile on Apple's icon grid (824 of 1024, radius 185).
    for pt in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            px = pt * scale
            k = px / 1024
            img = compose(px, BLACK, radius=round(185 * k), inset=round(100 * k))
            name = f"icon-mac-{pt}x{pt}{'@2x' if scale == 2 else ''}.png"
            save(img, f"{d}/{name}")
            images.append({"filename": name, "idiom": "mac",
                            "scale": f"{scale}x", "size": f"{pt}x{pt}"})
    write_json(f"{d}/Contents.json",
               {"images": images, "info": {"author": "xcode", "version": 1}})

    # In-app logo (lock screen, onboarding, settings, chat list header).
    d = os.path.join(XC, "AppLogo.imageset")
    for name in os.listdir(d):
        if name.endswith(".png"):
            os.remove(os.path.join(d, name))
    save(compose(512, BLACK), f"{d}/AppLogo.png", opaque=True)
    save(compose(512, DARK_TILE), f"{d}/AppLogo-dark.png", opaque=True)
    write_json(f"{d}/Contents.json", {
        "images": [
            {"filename": "AppLogo.png", "idiom": "universal"},
            {"appearances": [{"appearance": "luminosity", "value": "dark"}],
             "filename": "AppLogo-dark.png", "idiom": "universal"},
        ],
        "info": {"author": "xcode", "version": 1},
    })


def android():
    # Adaptive icon layers are 108 dp; only the inner 66 dp circle is
    # sure to stay visible. The glyph fits it at ~54 dp height.
    densities = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}
    for name, k in densities.items():
        px = round(108 * k)
        save(compose(px, None, height=54 / 108),
             f"{RES}/drawable-{name}/ic_launcher_foreground.png")
        # Legacy square icon (48 dp) for launchers without adaptive icons.
        lp = round(48 * k)
        save(compose(lp, BLACK, height=0.66, radius=round(lp * 0.18)),
             f"{RES}/mipmap-{name}/ic_launcher.png")


if __name__ == "__main__":
    ios_mac()
    android()
    print("ok")
