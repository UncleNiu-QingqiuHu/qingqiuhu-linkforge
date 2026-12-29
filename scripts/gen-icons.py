"""生成青丘湖Linkforge 应用图标（PNG 各档 + 多尺寸 ICO）。

设计：品牌青色对角渐变的圆角方形底板铺满画布，中央白色盾牌与深青网络拓扑，
保证在 16 / 24 / 32 px 系统托盘与桌面快捷方式中整体占满图标槽位、不因透明留白显得偏小。
16 / 24 px 省略盾内拓扑线条，避免缩到像素级后糊成一团。

用法：python scripts/gen-icons.py
依赖：Pillow（仅生成图标时需要，不进入运行时依赖）
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
ICON_DIR = ROOT / "src-tauri" / "icons"


def _quad(p0, p1, p2, n=24):
    out = []
    for i in range(1, n + 1):
        t = i / n
        mt = 1 - t
        out.append((mt * mt * p0[0] + 2 * mt * t * p1[0] + t * t * p2[0],
                    mt * mt * p0[1] + 2 * mt * t * p1[1] + t * t * p2[1]))
    return out


def _cubic(p0, p1, p2, p3, n=32):
    out = []
    for i in range(1, n + 1):
        t = i / n
        mt = 1 - t
        out.append((mt ** 3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t ** 3 * p3[0],
                    mt ** 3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t ** 3 * p3[1]))
    return out


def shield_outline():
    pts = [(256, 76), (402, 133)]
    pts += _quad((402, 133), (420, 141), (420, 164))
    pts += [(420, 276)]
    pts += _cubic((420, 276), (420, 352), (372, 424), (256, 464))
    pts += _cubic((256, 464), (140, 424), (92, 352), (92, 276))
    pts += [(92, 164)]
    pts += _quad((92, 164), (92, 141), (110, 133))
    pts += [(256, 76)]
    return pts


def render_master(size=1024):
    """渲染一张不带缩放的 1024 母版，带盾内拓扑。"""
    W = 1024
    c1, c2 = (45, 164, 168), (0, 86, 90)
    grad = Image.new("RGB", (W, W))
    px = grad.load()
    for y in range(W):
        for x in range(W):
            t = (x + y) / (2.0 * (W - 1))
            px[x, y] = (
                int(c1[0] + (c2[0] - c1[0]) * t),
                int(c1[1] + (c2[1] - c1[1]) * t),
                int(c1[2] + (c2[2] - c1[2]) * t),
            )

    hi = Image.new("L", (W, W), 0)
    hd = ImageDraw.Draw(hi)
    for r in range(640, 0, -4):
        a = int(85 * (1 - r / 640.0) ** 1.9)
        hd.ellipse([260 - r, 120 - r, 260 + r, 120 + r], fill=a)
    white = Image.new("RGB", (W, W), (200, 246, 247))
    grad = Image.composite(white, grad, hi.filter(ImageFilter.GaussianBlur(46)))

    tile = grad.convert("RGBA")
    mask = Image.new("L", (W, W), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, W - 1, W - 1], radius=int(W * 0.22), fill=255)
    tile.putalpha(mask)

    sh_h = 760.0
    sc = sh_h / 388.0
    tx = W / 2.0 - 256.0 * sc
    ty = W / 2.0 - 8 - 270.0 * sc
    tr = lambda p: (p[0] * sc + tx, p[1] * sc + ty)
    poly = [tr(p) for p in shield_outline()]

    shadow = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).polygon([(x, y + 24) for x, y in poly], fill=(0, 26, 28, 85))
    tile = Image.alpha_composite(tile, shadow.filter(ImageFilter.GaussianBlur(24)))

    layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ImageDraw.Draw(layer).polygon(poly, fill=(255, 255, 255, 255))
    tile = Image.alpha_composite(tile, layer)

    ink = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    idr = ImageDraw.Draw(ink)
    color = (9, 104, 109, 255)
    sw = int(round(18 * sc))

    def line(a, b):
        pa, pb = tr(a), tr(b)
        idr.line([pa, pb], fill=color, width=sw)
        for p in (pa, pb):
            idr.ellipse([p[0] - sw / 2, p[1] - sw / 2, p[0] + sw / 2, p[1] + sw / 2], fill=color)

    line((266, 174), (351, 251))
    line((351, 251), (164, 251))
    line((164, 251), (269, 329))
    line((262, 174), (262, 236))
    line((262, 282), (262, 329))
    for cx, cy, r in [(266, 174, 22), (351, 251, 28), (164, 251, 28), (269, 329, 22)]:
        p = tr((cx, cy))
        rr = r * sc
        idr.ellipse([p[0] - rr, p[1] - rr, p[0] + rr, p[1] + rr], fill=color)
    return Image.alpha_composite(tile, ink)


def render_basic(size):
    """小尺寸无拓扑简化版：仅渐变圆角底板 + 纯白盾牌。"""
    W = 1024
    c1, c2 = (45, 164, 168), (0, 86, 90)
    grad = Image.new("RGB", (W, W))
    px = grad.load()
    for y in range(W):
        for x in range(W):
            t = (x + y) / (2.0 * (W - 1))
            px[x, y] = (
                int(c1[0] + (c2[0] - c1[0]) * t),
                int(c1[1] + (c2[1] - c1[1]) * t),
                int(c1[2] + (c2[2] - c1[2]) * t),
            )
    tile = grad.convert("RGBA")
    mask = Image.new("L", (W, W), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, W - 1, W - 1], radius=int(W * 0.22), fill=255)
    tile.putalpha(mask)

    sc = 760.0 / 388.0
    tx = W / 2.0 - 256.0 * sc
    ty = W / 2.0 - 8 - 270.0 * sc
    poly = [(x * sc + tx, y * sc + ty) for x, y in shield_outline()]
    layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ImageDraw.Draw(layer).polygon(poly, fill=(255, 255, 255, 255))
    tile = Image.alpha_composite(tile, layer)
    return tile.resize((size, size), Image.LANCZOS)


def downsample(master, size):
    return master.resize((size, size), Image.LANCZOS)


def build_ico(images):
    """按 32 位 BMP 内嵌写 ICO（16~64 用 BMP 以兼容旧安装器/资源工具，256 同样用 BMP）。"""
    entries = []
    payloads = []
    offset = 6 + 16 * len(images)
    for size, im in images:
        rgba = im.convert("RGBA")
        w = h = size
        raw = bytearray()
        for y in range(h - 1, -1, -1):
            for x in range(w):
                r, g, b, a = rgba.getpixel((x, y))
                raw += bytes((b, g, r, a))
        # AND 掩码（全 0，透明度由 alpha 通道表达），每行按 32 位对齐
        and_row = ((w + 31) // 32) * 4
        and_mask = bytes(and_row * h)
        dib = bytearray()
        dib += (40).to_bytes(4, "little")
        dib += w.to_bytes(4, "little", signed=True)
        dib += (h * 2).to_bytes(4, "little", signed=True)
        dib += (1).to_bytes(2, "little")
        dib += (32).to_bytes(2, "little")
        dib += (0).to_bytes(4, "little")
        dib += len(raw).to_bytes(4, "little")
        dib += (0).to_bytes(4, "little") * 4
        dib += raw
        dib += and_mask
        payloads.append(bytes(dib))
        entries.append((size, len(dib)))

    out = bytearray()
    out += (0).to_bytes(2, "little") + (1).to_bytes(2, "little") + len(entries).to_bytes(2, "little")
    for (size, length), payload in zip(entries, payloads):
        entry = bytearray()
        entry += bytes((0 if size >= 256 else size, 0 if size >= 256 else size, 0, 0))
        entry += (1).to_bytes(2, "little") + (32).to_bytes(2, "little")
        entry += length.to_bytes(4, "little") + offset.to_bytes(4, "little")
        out += entry
        offset += length
    for payload in payloads:
        out += payload
    return bytes(out)


def main():
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    master = render_master()

    png_sizes = {
        512: "icon.png",
        256: "128x128@2x.png",
        128: "128x128.png",
        64: "64x64.png",
        32: "32x32.png",
        24: "24x24.png",
        16: "16x16.png",
    }
    for size, name in png_sizes.items():
        im = downsample(master, size) if size >= 32 else render_basic(size)
        im.save(ICON_DIR / name)
        print("wrote", name, im.size)

    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    frames = []
    for s in ico_sizes:
        im = downsample(master, s) if s >= 32 else render_basic(s)
        frames.append((s, im))
    (ICON_DIR / "icon.ico").write_bytes(build_ico(frames))
    print("wrote icon.ico", len(frames), "entries")


if __name__ == "__main__":
    main()
