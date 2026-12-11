# project: basilica (lua-extract), standalone analysis, Python 3.12 (D:\Tools\venv)
# Follow-up scan: look for LuaJIT/Lua version strings, debug chunk-name patterns (Lua source
# chunk names are usually "@path/to/file.lua" strings living right next to the bytecode they
# describe), and UnLua-specific marker strings, to map out where real game scripts live in
# memory (as opposed to the generic OOP bootstrap code already found).

import sys, re

CHUNK = 64 * 1024 * 1024
OVERLAP = 4096

NEEDLES = {
    "luajit_version": [b"LuaJIT 2.", b"LuaJIT ", b"Lua 5."],
    "unlua_marker": [b"UnLua", b"unlua_", b"CreateUnLuaModule"],
    "chunk_name_at_lua": [],  # handled via regex below
    "script_release_path": [b"ScriptRelease", b"/Game/", b"Content/Script"],
}

CHUNKNAME_RE = re.compile(rb"@[A-Za-z0-9_./\\]{4,80}\.lua")

def scan(path):
    counts = {k: 0 for k in NEEDLES}
    first_hits = {k: [] for k in NEEDLES}
    chunk_hits = []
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

            for name, patterns in NEEDLES.items():
                for pattern in patterns:
                    start = 0
                    while True:
                        idx = data.find(pattern, start)
                        if idx == -1:
                            break
                        counts[name] += 1
                        abs_off = base + idx
                        if len(first_hits[name]) < 15:
                            ctx = data[max(0, idx - 16):idx + len(pattern) + 64]
                            first_hits[name].append((abs_off, ctx))
                        start = idx + 1

            for m in CHUNKNAME_RE.finditer(data):
                if len(chunk_hits) < 500:
                    chunk_hits.append((base + m.start(), m.group()))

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

    uniq_chunknames = sorted(set(h[1] for h in chunk_hits))
    print(f"[lua_chunk_names] unique: {len(uniq_chunknames)} (total matches: {len(chunk_hits)})")
    for name in uniq_chunknames[:200]:
        print(f"    {name.decode('latin1')}")

if __name__ == "__main__":
    scan(sys.argv[1])
