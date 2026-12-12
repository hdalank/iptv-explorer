"""Draws the IPTV Explorer icon and writes icon.png, icon.ico (Windows) and icon.icns (Mac). Needs Pillow."""
import os
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
S = 2048
im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(im)
m = int(S * 0.08)
d.rounded_rectangle([m, m, S - m, S - m], radius=int(S * 0.2), fill=(22, 25, 28, 255))
d.rounded_rectangle([m, m, S - m, int(S * 0.52)], radius=int(S * 0.2), fill=(36, 41, 46, 255))
d.rectangle([m, int(S * 0.40), S - m, int(S * 0.52)], fill=(36, 41, 46, 255))
cx, cy = S * 0.5, S * 0.42
d.polygon([(cx - S * 0.17, cy - S * 0.2), (cx - S * 0.17, cy + S * 0.2), (cx + S * 0.22, cy)], fill=(232, 37, 26, 255))
w, white = int(S * 0.05), (240, 243, 245, 255)
d.rounded_rectangle([int(S * 0.27), int(S * 0.74), int(S * 0.73), int(S * 0.74) + w], radius=w // 2, fill=white)
d.rounded_rectangle([int(S * 0.27), int(S * 0.66), int(S * 0.27) + w, int(S * 0.74) + w], radius=w // 2, fill=white)
d.rounded_rectangle([int(S * 0.73) - w, int(S * 0.66), int(S * 0.73), int(S * 0.74) + w], radius=w // 2, fill=white)
d.rectangle([int(S * 0.5) - w // 2, int(S * 0.60), int(S * 0.5) + w // 2, int(S * 0.68)], fill=white)
d.polygon([(S * 0.44, S * 0.665), (S * 0.56, S * 0.665), (S * 0.5, S * 0.715)], fill=white)
big = im.resize((1024, 1024), Image.LANCZOS)
big.save(os.path.join(HERE, "icon.png"))
big.save(os.path.join(HERE, "icon.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
big.save(os.path.join(HERE, "icon.icns"))
print("icons written")
