#!/usr/bin/env python3
"""Bake the bot token, chat id and string seed into src/cfg.h.

Usage:
  python tools/configure.py --token 123:AAH... --chat 123456789
  python tools/configure.py --rotate-strings

Keys are random per invocation. Rerun on every new sample so a burned token
never ends up in a rebuild.
"""
import argparse
import base64
import os
import re
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG = os.path.join(ROOT, "src", "cfg.h")


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))


def arr(name: str, data: bytes, width: int = 8) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = ", ".join(f"0x{b:02X}" for b in data[i:i + width])
        lines.append("    " + chunk)
    body = ",\n".join(lines)
    return f"static const uint8_t {name}[] = {{\n{body}\n}};"


def replace_block(src: str, name: str, new: str) -> str:
    pattern = rf"static const uint8_t {name}\[\] = \{{.*?\}};"
    if not re.search(pattern, src, re.S):
        sys.exit(f"[!] {name} not found in cfg.h")
    return re.sub(pattern, new, src, flags=re.S)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token")
    ap.add_argument("--chat")
    ap.add_argument("--rotate-strings", action="store_true")
    args = ap.parse_args()

    with open(CFG, "r", encoding="utf-8") as f:
        src = f.read()

    if args.token and args.chat:
        kt = secrets.token_bytes(8)
        kc = secrets.token_bytes(8)
        et = xor(base64.b64encode(args.token.encode()), kt)
        ec = xor(base64.b64encode(args.chat.encode()), kc)

        src = replace_block(src, "XK_TOKEN", arr("XK_TOKEN", kt))
        src = replace_block(src, "XK_CHAT", arr("XK_CHAT", kc))
        src = replace_block(src, "ENC_BOT_TOKEN", arr("ENC_BOT_TOKEN", et))
        src = replace_block(src, "ENC_CHAT_ID", arr("ENC_CHAT_ID", ec))

        print(f"[+] token: {len(args.token)} chars, chat: {args.chat}")

    if args.rotate_strings:
        seed = secrets.randbits(32)
        src, n = re.subn(r"#define CFG_MUTEX_SEED\s+0x[0-9A-Fa-f]+u",
                         f"#define CFG_MUTEX_SEED     0x{seed:08X}u", src)
        if n:
            print(f"[+] mutex seed rotated to 0x{seed:08X}")

    with open(CFG, "w", encoding="utf-8") as f:
        f.write(src)

    print("[+] cfg.h written — rebuild, then sign")


if __name__ == "__main__":
    main()