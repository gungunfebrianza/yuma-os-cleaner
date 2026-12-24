"""Draw yuma's app icon and write it as PNG, ICO (Windows) and ICNS (macOS). Pure Python, no image
library: each pixel is sampled several times and averaged, which is enough for flat shapes.

    python tools/make_icon.py            # writes yuma/assets/yuma.png, yuma.ico, yuma.icns

The design: a rounded square with a cyan-to-indigo gradient, a white disk gauge (270 degree ring,
two thirds lit: free space coming back) and a small sparkle for "clean".
"""
import math
import os
import struct
import sys
import zlib

TOP_LEFT = (34, 211, 238)  # cyan-400
BOTTOM_RIGHT = (79, 70, 229)  # indigo-600
LIT = 0.68  # share of the gauge that is lit
ASSETS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "yuma", "assets")


def _mix(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def _over(dst, rgb, alpha):
    """Paint rgb at alpha over dst (r, g, b, a), all floats 0..1 for alpha, 0..255 for colour."""
    r, g, b, a = dst
    out_a = alpha + a * (1 - alpha)
    if out_a <= 0:
        return (0.0, 0.0, 0.0, 0.0)
    mix = [(rgb[i] * alpha + (r, g, b)[i] * a * (1 - alpha)) / out_a for i in range(3)]
    return (mix[0], mix[1], mix[2], out_a)


def sample(u: float, v: float):
    """Colour of the icon at (u, v) in 0..1, y down: (r, g, b, alpha)."""
    px = (0.0, 0.0, 0.0, 0.0)
    # background: a superellipse inside the macOS icon grid (about 10% margin on each side)
    cx, cy, half = 0.5, 0.5, 0.405
    nx, ny = (u - cx) / half, (v - cy) / half
    if abs(nx) ** 5 + abs(ny) ** 5 > 1:
        return px
    t = min(1.0, max(0.0, (u + v - 0.1) / 1.8))
    px = _over(px, _mix(TOP_LEFT, BOTTOM_RIGHT, t), 1.0)
    if ny < 0:  # soft light from the top
        px = _over(px, (255, 255, 255), 0.10 * (-ny))
    # gauge: a ring from -135 to +135 degrees (0 = straight up, clockwise)
    gx, gy = u - 0.5, v - 0.54
    r = math.hypot(gx, gy)
    if 0.185 <= r <= 0.275:
        ang = math.degrees(math.atan2(gx, -gy))  # 0 at the top, positive clockwise
        if -135 <= ang <= 135:
            lit = ang <= -135 + 270 * LIT
            px = _over(px, (255, 255, 255), 1.0 if lit else 0.28)
    # rounded caps at both ends of the lit arc
    for a_deg in (-135, -135 + 270 * LIT):
        a = math.radians(a_deg)
        ex, ey = 0.5 + 0.23 * math.sin(a), 0.54 - 0.23 * math.cos(a)
        if math.hypot(u - ex, v - ey) <= 0.045:
            px = _over(px, (255, 255, 255), 1.0)
    # hub and needle pointing at the end of the lit arc
    if r <= 0.05:
        px = _over(px, (255, 255, 255), 1.0)
    a = math.radians(-135 + 270 * LIT)
    dx, dy = math.sin(a), -math.cos(a)
    along = gx * dx + gy * dy
    across = abs(gx * dy - gy * dx)
    if 0 <= along <= 0.15 and across <= 0.022 * (1 - along / 0.2):
        px = _over(px, (255, 255, 255), 1.0)
    # sparkle: a four-point star (astroid) top right
    sx, sy, s = 0.735, 0.255, 0.085
    ax, ay = abs(u - sx), abs(v - sy)
    if ax <= s and ay <= s and math.sqrt(ax / s) + math.sqrt(ay / s) <= 1.0:
        px = _over(px, (255, 255, 255), 1.0)
    sx2, sy2, s2 = 0.80, 0.36, 0.035
    ax, ay = abs(u - sx2), abs(v - sy2)
    if ax <= s2 and ay <= s2 and math.sqrt(ax / s2) + math.sqrt(ay / s2) <= 1.0:
        px = _over(px, (255, 255, 255), 0.85)
    return px


def render(size: int, ss: int) -> bytes:
    """RGBA rows for a size x size icon, ss x ss samples per pixel."""
    rows = bytearray()
    step = 1.0 / (size * ss)
    for y in range(size):
        rows.append(0)  # PNG filter: none
        for x in range(size):
            r = g = b = a = 0.0
            for j in range(ss):
                for i in range(ss):
                    pr, pg, pb, pa = sample((x * ss + i + 0.5) * step, (y * ss + j + 0.5) * step)
                    r += pr * pa
                    g += pg * pa
                    b += pb * pa
                    a += pa
            n = ss * ss
            if a > 0:
                rows += bytes((round(r / a), round(g / a), round(b / a), round(255 * a / n)))
            else:
                rows += b"\0\0\0\0"
    return bytes(rows)


def png(size: int, ss: int) -> bytes:
    raw = render(size, ss)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def ico(images: dict[int, bytes]) -> bytes:
    """ICO with PNG-compressed entries (Windows Vista and later read these)."""
    sizes = sorted(images)
    head = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries, blobs = b"", b""
    for s in sizes:
        data = images[s]
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    return head + entries + blobs


ICNS_TYPES = {16: b"icp4", 32: b"icp5", 128: b"ic07", 256: b"ic08", 512: b"ic09", 1024: b"ic10"}


def icns(images: dict[int, bytes]) -> bytes:
    body = b"".join(ICNS_TYPES[s] + struct.pack(">I", len(d) + 8) + d for s, d in sorted(images.items()))
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def main() -> int:
    os.makedirs(ASSETS, exist_ok=True)
    plan = {16: 4, 32: 4, 48: 4, 64: 3, 128: 3, 256: 2, 512: 2, 1024: 1}
    if "--quick" in sys.argv:
        plan = {16: 2, 32: 2, 48: 2, 64: 2, 128: 2, 256: 1, 512: 1, 1024: 1}
    images = {}
    for size, ss in plan.items():
        images[size] = png(size, ss)
        print(f"{size}px", flush=True)
    with open(os.path.join(ASSETS, "yuma.png"), "wb") as fh:
        fh.write(images[512])
    with open(os.path.join(ASSETS, "yuma.ico"), "wb") as fh:
        fh.write(ico({s: images[s] for s in (16, 32, 48, 64, 128, 256)}))
    with open(os.path.join(ASSETS, "yuma.icns"), "wb") as fh:
        fh.write(icns({s: images[s] for s in ICNS_TYPES}))
    print(f"wrote {ASSETS}/yuma.png, yuma.ico, yuma.icns")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
