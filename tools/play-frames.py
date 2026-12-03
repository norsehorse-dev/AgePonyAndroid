#!/usr/bin/env python3
"""
Captioned Play Store frames from the raw store screenshots.

tools/play-screenshots.sh writes plain captures to
fastlane/metadata/android/<locale>/images/phoneScreenshots/<n>_<screen>.png, which is what
F-Droid shows. This turns each one into a 1080x1920 frame for Google Play: the brand teal as a
gradient, a headline in the listing's language, and the capture inside a phone outline. Output
goes to play-assets/screenshots/<locale>/, and `fastlane metadata` uploads from there.

Needs Pillow (python3 -m pip install pillow). Fonts: Inter for Latin and Cyrillic and Noto Sans
CJK for Chinese when they are installed, otherwise the macOS system fonts. Override with
AGEPONY_FRAME_FONT and AGEPONY_FRAME_FONT_CJK.

Usage: tools/play-frames.py [--raw DIR] [--out DIR]
"""
import argparse
import os
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1080, 1920
TOP = (0x0E, 0x7D, 0x7A)      # AccentLight
BOTTOM = (0x00, 0x36, 0x3D)   # OnAccentDark
BEZEL = (0x12, 0x13, 0x14)    # NeutralBackgroundDark
HEADLINE_TOP = 120
HEADLINE_BOX = 300            # room for two lines
PHONE_TOP = HEADLINE_TOP + HEADLINE_BOX + 40
PHONE_W = 860
BEZEL_W = 14
RADIUS = 64
MARGIN = 80

CAPTIONS = {
    "en-US": {"files": "Encrypt files with age", "identities": "Quantum-safe and hardware keys",
              "text": "Encrypt and sign text", "notes": "Notes behind their own passphrase",
              "settings": "Biometrics, password or PIN"},
    "de-DE": {"files": "Dateien mit age verschlüsseln", "identities": "Quantensichere und Hardware-Schlüssel",
              "text": "Text verschlüsseln und signieren", "notes": "Notizen mit eigener Passphrase",
              "settings": "Biometrie, Passwort oder PIN"},
    "es-ES": {"files": "Cifra archivos con age", "identities": "Claves poscuánticas y de hardware",
              "text": "Cifra y firma texto", "notes": "Notas con su propia frase de contraseña",
              "settings": "Biometría, contraseña o PIN"},
    "fr-FR": {"files": "Chiffrez vos fichiers avec age", "identities": "Clés post-quantiques et matérielles",
              "text": "Chiffrez et signez du texte", "notes": "Des notes avec leur propre phrase secrète",
              "settings": "Biométrie, mot de passe ou code PIN"},
    "it-IT": {"files": "Cifra i file con age", "identities": "Chiavi post-quantistiche e hardware",
              "text": "Cifra e firma il testo", "notes": "Note con la propria passphrase",
              "settings": "Biometria, password o PIN"},
    "pt-BR": {"files": "Criptografe arquivos com age", "identities": "Chaves pós-quânticas e de hardware",
              "text": "Criptografe e assine texto", "notes": "Notas com frase secreta própria",
              "settings": "Biometria, senha ou PIN"},
    "ru-RU": {"files": "Шифрование файлов с age", "identities": "Постквантовые и аппаратные ключи",
              "text": "Шифрование и подпись текста", "notes": "Заметки с собственной парольной фразой",
              "settings": "Биометрия, пароль или PIN-код"},
    "zh-CN": {"files": "用 age 加密文件", "identities": "抗量子密钥与硬件密钥",
              "text": "加密文本并签名", "notes": "每条笔记都有自己的密码短语",
              "settings": "生物识别、密码或 PIN"},
}

LATIN_FONTS = [
    os.environ.get("AGEPONY_FRAME_FONT", ""),
    "/usr/share/fonts/opentype/inter/InterDisplay-Bold.otf",
    os.path.expanduser("~/Library/Fonts/InterDisplay-Bold.otf"),
    os.path.expanduser("~/Library/Fonts/Inter-Bold.otf"),
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/Library/Fonts/Arial Bold.ttf",
]
CJK_FONTS = [
    os.environ.get("AGEPONY_FRAME_FONT_CJK", ""),
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
]


def font_path(locale):
    for path in (CJK_FONTS if locale.startswith("zh") else LATIN_FONTS):
        if path and os.path.exists(path):
            return path
    sys.exit(f"No headline font found for {locale}. Set AGEPONY_FRAME_FONT or AGEPONY_FRAME_FONT_CJK.")


def wrap(draw, text, font, width, cjk):
    """Greedy wrap to [width]. Chinese breaks between any two characters."""
    units = list(text) if cjk else text.split(" ")
    joiner = "" if cjk else " "
    lines, line = [], ""
    for unit in units:
        trial = unit if not line else line + joiner + unit
        if draw.textlength(trial, font=font) <= width or not line:
            line = trial
        else:
            lines.append(line)
            line = unit
    if line:
        lines.append(line)
    return lines


def headline(draw, text, locale):
    """The largest size at which the caption fits two lines."""
    path, cjk = font_path(locale), locale.startswith("zh")
    for size in range(84, 43, -4):
        font = ImageFont.truetype(path, size)
        lines = wrap(draw, text, font, W - 2 * MARGIN, cjk)
        widest = max(draw.textlength(l, font=font) for l in lines)
        if len(lines) <= 2 and widest <= W - 2 * MARGIN:
            return font, lines, size
    sys.exit(f"Caption too long for {locale}: {text}")


def background():
    column = Image.new("RGB", (1, H))
    for y in range(H):
        t = y / (H - 1)
        column.putpixel((0, y), tuple(round(a + (b - a) * t) for a, b in zip(TOP, BOTTOM)))
    return column.resize((W, H))


def frame(raw_path, caption, locale, out_path):
    canvas = background()
    draw = ImageDraw.Draw(canvas)

    font, lines, size = headline(draw, caption, locale)
    line_h = round(size * 1.18)
    y = HEADLINE_TOP + (HEADLINE_BOX - line_h * len(lines)) // 2
    for line in lines:
        x = (W - draw.textlength(line, font=font)) / 2
        draw.text((x, y), line, font=font, fill=(255, 255, 255))
        y += line_h

    shot = Image.open(raw_path).convert("RGB")
    inner_w = PHONE_W - 2 * BEZEL_W
    shot = shot.resize((inner_w, round(shot.height * inner_w / shot.width)), Image.LANCZOS)

    left = (W - PHONE_W) // 2
    # The phone runs off the bottom edge, so only its top corners are rounded on the canvas.
    draw.rounded_rectangle(
        (left, PHONE_TOP, left + PHONE_W, H + RADIUS * 2), radius=RADIUS, fill=BEZEL,
    )
    visible_h = min(shot.height, H - PHONE_TOP - BEZEL_W)
    shot = shot.crop((0, 0, inner_w, visible_h))
    mask = Image.new("L", shot.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, inner_w, visible_h + RADIUS * 2), radius=RADIUS - BEZEL_W, fill=255,
    )
    canvas.paste(shot, (left + BEZEL_W, PHONE_TOP + BEZEL_W), mask)

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    canvas.save(out_path, "PNG", optimize=True)


def main():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default=os.path.join(root, "fastlane", "metadata", "android"))
    parser.add_argument("--out", default=os.path.join(root, "play-assets", "screenshots"))
    args = parser.parse_args()

    made = 0
    for locale, captions in CAPTIONS.items():
        raw_dir = os.path.join(args.raw, locale, "images", "phoneScreenshots")
        if not os.path.isdir(raw_dir):
            sys.exit(f"No screenshots for {locale} in {raw_dir}. Run tools/play-screenshots.sh first.")
        names = sorted(n for n in os.listdir(raw_dir) if n.endswith(".png") and "_" in n)
        if len(names) != len(captions):
            sys.exit(f"{locale}: expected {len(captions)} screenshots named <n>_<screen>.png, found {len(names)}.")
        for name in names:
            screen = name[:-4].split("_", 1)[1]
            if screen not in captions:
                sys.exit(f"{locale}: no caption for {name}.")
            frame(os.path.join(raw_dir, name), captions[screen], locale, os.path.join(args.out, locale, name))
            made += 1
    print(f"{made} frames written to {os.path.normpath(args.out)}")


if __name__ == "__main__":
    main()
