# generate_icons.py — run once to create all icon sizes
from PIL import Image, ImageDraw, ImageFont
import os

os.makedirs("static/icons", exist_ok=True)

sizes = [72, 96, 128, 144, 152, 192, 384, 512]

for size in sizes:
    img  = Image.new("RGB", (size, size), "#0d2e6e")
    draw = ImageDraw.Draw(img)

    # Draw shield shape
    margin = size // 6
    draw.rectangle([margin, margin, size-margin, size-margin],
                   fill="#1a56db", outline="#00c471", width=max(2, size//40))

    # Draw S letter
    font_size = size // 2
    try:
        font = ImageFont.truetype(
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            font_size
        )
    except:
        font = ImageFont.load_default()

    draw.text((size//2, size//2), "S", font=font,
              fill="#00c471", anchor="mm")

    img.save(f"static/icons/icon-{size}.png")
    print(f"Created icon-{size}.png")

print("All icons created!")
