# project: basilica (lua-extract), Python 3.12 (D:\Tools\venv)
# Lua 5.4 short-string (TString) layout on this build's ABI (64-bit, standard lstate.h/lobject.h):
#   GCObject header: GCObject *next (8) | lu_byte tt (1) | lu_byte marked (1) | padding(6) = 16 bytes
#   TString extra fields: lu_byte extra (1) | lu_byte shrlen (1) | padding(2) | unsigned int hash(4) = 8 bytes
#   -> 24 bytes of header immediately before the raw char data for a short string (LUA_VSHRSTR).
# tt for short strings is ctb(LUA_VSHRSTR) = LUA_TSTRING(4) | VARBIT(0)<<4 | BIT_ISCOLLECTABLE(0x40)
#   i.e. tt byte should be 0x44 for an interned short string (collectable bit set, variant 0).
# marked byte should be a small GC color/age value (<= ~0x30 typically, never printable garbage).
#
# This is a verification pass: for each candidate base-library name string found in the dump,
# check whether the 24 bytes immediately preceding it look like a plausible TString header.
# Report pass/fail per candidate -- not a guess, a structural check against known Lua 5.4 layout.

import sys

CANDIDATES = [
    b"xpcall", b"pcall", b"ipairs", b"pairs", b"select", b"tostring", b"tonumber",
    b"print", b"assert", b"rawget", b"rawset", b"rawequal", b"require", b"unpack",
    b"collectgarbage", b"getmetatable", b"setmetatable", b"type", b"next", b"error",
    b"_VERSION", b"_G", b"_LOADED",
]

CHUNK = 64 * 1024 * 1024
OVERLAP = 64

def check_header(data, str_start_in_buf, expected_len):
    hdr_start = str_start_in_buf - 24
    if hdr_start < 0:
        return None
    hdr = data[hdr_start:str_start_in_buf]
    if len(hdr) < 24:
        return None
    tt = hdr[8]
    marked = hdr[9]
    extra = hdr[16]
    shrlen = hdr[17]
    hashval = int.from_bytes(hdr[20:24], "little")
    ok = (tt == 0x44) and (shrlen == expected_len) and (marked <= 0x30)
    return {
        "ok": ok, "tt": tt, "marked": marked, "extra": extra,
        "shrlen": shrlen, "shrlen_expected": expected_len, "hash": hashval,
    }

def scan(path):
    hits = {c: [] for c in CANDIDATES}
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
            for cand in CANDIDATES:
                start = 0
                while True:
                    idx = data.find(cand, start)
                    if idx == -1:
                        break
                    # require a non-alnum/underscore byte right after, so "pairs" doesn't match
                    # inside "ipairs" etc. (still allow ipairs/pairs both to be found independently)
                    nxt = data[idx + len(cand): idx + len(cand) + 1]
                    if nxt and (nxt.isalnum() or nxt == b"_"):
                        start = idx + 1
                        continue
                    result = check_header(data, idx, len(cand))
                    if result is not None:
                        abs_off = base + idx
                        hits[cand].append((abs_off, result))
                    start = idx + 1
            prev_tail = data[-OVERLAP:]
            offset += len(buf)
            total += len(buf)
            print(f"\rscanned {total/1024/1024/1024:.2f} GB", end="", file=sys.stderr)
    print(file=sys.stderr)

    for cand in CANDIDATES:
        rows = hits[cand]
        ok_rows = [r for r in rows if r[1]["ok"]]
        print(f"[{cand.decode()}] total occurrences checked: {len(rows)}  plausible TString headers: {len(ok_rows)}")
        for abs_off, r in ok_rows[:5]:
            print(f"    @0x{abs_off:x}  tt=0x{r['tt']:02x} marked=0x{r['marked']:02x} extra=0x{r['extra']:02x} shrlen={r['shrlen']} hash=0x{r['hash']:08x}")

if __name__ == "__main__":
    scan(sys.argv[1])
