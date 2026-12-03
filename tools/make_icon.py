#!/usr/bin/env python3
"""Generate res/icon.ico — multi-resolution, no third-party deps.

Design: rounded navy tile with a white chevron. Reads like a runtime
component icon, which is what the version block claims to be.

Usage: python tools/make_icon.py [out_path]
"""
import math
import os
import struct
import sys

SIZES = (16, 32, 48, 256)

BG_TOP = (26, 42, 74)
BG_BOT = (12, 20, 38)
FG = (240, 246, 255)
RADIUS_RATIO = 0.22


def _lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def _seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    L = dx * dx + dy * dy
    if L == 0.0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / L))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _rounded(x, y, s, r):
    cx = min(max(x, r), s - r)
    cy = min(max(y, r), s - r)
    return math.hypot(x - cx, y - cy) <= r


def render(s):
    r = s * RADIUS_RATIO
    thick = max(1.0, s * 0.085)
    ax, ay = s * 0.28, s * 0.22
    bx, by = s * 0.50, s * 0.78
    cx, cy = s * 0.72, s * 0.22
    aa = 1.0 if s >= 48 else 0.5
    px = []
    for y in range(s):
        row = []
        for x in range(s):
            fx, fy = x + 0.5, y + 0.5
            inside = _rounded(fx, fy, s, r)
            if not inside:
                row.append((0, 0, 0, 0))
                continue
            base = _lerp(BG_TOP, BG_BOT, y / max(1, s - 1))
            d = min(_seg_dist(fx, fy, ax, ay, bx, by),
                    _seg_dist(fx, fy, bx, by, cx, cy))
            if s >= 48:
                edge = max(0.0, min(1.0, (thick * 0.5 + aa - d) / (2 * aa)))
            else:
                edge = 1.0 if d <= thick * 0.5 else 0.0
            col = _lerp(base, FG, edge)
            row.append((col[0], col[1], col[2], 255))
        px.append(row)
    return px


def bmp_entry(px, s):
    hdr = struct.pack("<IiiHHIIiiII", 40, s, s * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = bytearray()
    for y in range(s - 1, -1, -1):
        for x in range(s):
            r, g, b, a = px[y][x]
            body += bytes((b, g, r, a))
    mask_row = ((s + 31) // 32) * 4
    body += b"\x00" * (mask_row * s)
    return hdr + bytes(body)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "res", "icon.ico")
    blobs = [(s, bmp_entry(render(s), s)) for s in SIZES]

    ico = bytearray(struct.pack("<HHH", 0, 1, len(blobs)))
    offset = 6 + 16 * len(blobs)
    for s, blob in blobs:
        dim = 0 if s >= 256 else s
        ico += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
    for _, blob in blobs:
        ico += blob

    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(ico)
    print(f"wrote {out} ({len(ico)} bytes, sizes {', '.join(map(str, SIZES))})")


if __name__ == "__main__":
    main()