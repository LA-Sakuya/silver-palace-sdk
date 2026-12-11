# project: basilica (lua-extract), standalone analysis, Python 3.12 (D:\Tools\venv)
# Streams a large procdump .dmp file in overlapping chunks looking for:
#   - Lua bytecode magic (\x1bLua) and common Lua source tokens (decrypted script evidence)
#   - the AES Rijndael S-box signature (confirm presence / count occurrences in live memory)
# Report-only: does not modify or extract anything, just prints offsets + short context.

import sys

CHUNK = 64 * 1024 * 1024
OVERLAP = 4096

NEEDLES = {
    "lua_bytecode_magic": b"\x1bLua",
    "lua_source_function": b"function ",
    "lua_source_local": b"local ",
    "lua_source_require": b"require(",
    "aes_sbox_head": bytes([0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76]),
}

def scan(path):
    counts = {k: 0 for k in NEEDLES}
    first_hits = {k: [] for k in NEEDLES}
    total = 0
    with open(path, "rb") as f:
        prev_tail = b""
        offset = 0
        while True:
            buf = f.read(CHUNK)
            if not buf:
                break
            data = prev_tail + buf
            base = offset - len(prev_tail)
            for name, pattern in NEEDLES.items():
                start = 0
                while True:
                    idx = data.find(pattern, start)
                    if idx == -1:
                        break
                    counts[name] += 1
                    abs_off = base + idx
                    if len(first_hits[name]) < 20:
                        ctx = data[max(0, idx - 16):idx + len(pattern) + 48]
                        first_hits[name].append((abs_off, ctx))
                    start = idx + 1
            prev_tail = data[-OVERLAP:]
            offset += len(buf)
            total += len(buf)
            print(f"\rscanned {total/1024/1024/1024:.2f} GB", end="", file=sys.stderr)
    print(file=sys.stderr)

    for name in NEEDLES:
        print(f"[{name}] total hits: {counts[name]}")
        for abs_off, ctx in first_hits[name][:10]:
            printable = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)
            print(f"    @0x{abs_off:x}  {printable!r}")

if __name__ == "__main__":
    scan(sys.argv[1])
