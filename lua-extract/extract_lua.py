# project: basilica (lua-extract), Python 3.12 (D:\Tools\venv). Standalone, reads a procdump
# full memory dump and pulls out contiguous plaintext Lua-source blocks that are sitting in the
# game's memory (the scripts are already decrypted at runtime, so no pak key is needed).
#
# Strategy: stream the dump, isolate maximal runs of printable text (carrying an in-progress run
# across read boundaries so a whole source file is never split), score each run for "Lua-ness"
# by keyword density, dedupe by content hash, and write each unique block to extracted_lua/ with
# a name guessed from its content. Writes index.tsv with hash / size / guessed-name / preview.
import os, re, sys, hashlib

DUMP = r"F:\JB_Testing\basilica\lua-extract\shipping_live-1.dmp"
OUTDIR = r"F:\JB_Testing\basilica\lua-extract\extracted_lua"

READ = 64 * 1024 * 1024
MAX_RUN = 8 * 1024 * 1024          # cap a single carried run; no Lua source is this big
MIN_LEN = 160                      # ignore tiny fragments
PRINTABLE = (b"[\\t\\n\\r\\x20-\\x7e\\x80-\\xff]")
RUN_RE = re.compile(PRINTABLE + b"{" + str(MIN_LEN).encode() + b",}")

# Keyword set that, taken together, strongly implies Lua *source* (not random text/other langs).
KW = [b"function", b"local ", b"end\n", b"end\r", b"end ", b"then", b"elseif", b"return",
      b"require", b"self", b"pairs", b"ipairs", b"nil", b"not ", b"and ", b" or ", b"..",
      b"true", b"false", b"=="]
STRONG = [b"function", b"local ", b"require", b"self"]  # must see several of these

NAME_RES = [
    re.compile(rb"require\(?['\"]([A-Za-z0-9_.%/]{3,80})['\"]"),
    re.compile(rb"---@?class\s+([A-Za-z0-9_.]{2,60})"),
    re.compile(rb"\bmodule\(['\"]([A-Za-z0-9_.]{3,80})['\"]"),
    re.compile(rb"@([A-Za-z0-9_./\\]{4,80}\.lua)"),
    re.compile(rb"\blocal\s+([A-Za-z_][A-Za-z0-9_]{2,40})\s*=\s*(?:class|Class|UClass|{)"),
]

def lua_score(b):
    if len(b) < MIN_LEN:
        return 0
    nl = b.count(b"\n")
    if nl < 3:
        return 0
    strong = sum(1 for k in STRONG if k in b)
    if strong < 2:
        return 0
    total = sum(b.count(k) for k in KW)
    # density of code punctuation
    punct = b.count(b"(") + b.count(b")") + b.count(b"=") + b.count(b"\t")
    if total < 8 or punct < 10:
        return 0
    return total + strong * 3

def guess_name(b):
    for rx in NAME_RES:
        m = rx.search(b)
        if m:
            raw = m.group(1).decode("ascii", "ignore")
            slug = re.sub(r"[^A-Za-z0-9_.]+", "_", raw).strip("_.")
            if slug:
                return slug[:60]
    return None

def process_run(run, seen, index, counters):
    counters["runs"] += 1
    sc = lua_score(run)
    if sc <= 0:
        return
    h = hashlib.sha1(run).hexdigest()
    if h in seen:
        counters["dup"] += 1
        return
    seen.add(h)
    name = guess_name(run)
    counters["kept"] += 1
    idx = counters["kept"]
    base = f"{idx:04d}_{name}" if name else f"{idx:04d}_{h[:10]}"
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", base)[:70]
    path = os.path.join(OUTDIR, base + ".lua")
    with open(path, "wb") as fh:
        fh.write(run)
    preview = run[:70].replace(b"\n", b" ").replace(b"\t", b" ").decode("ascii", "replace")
    index.append(f"{h}\t{len(run)}\t{sc}\t{name or '-'}\t{base}.lua\t{preview}")

def main():
    os.makedirs(OUTDIR, exist_ok=True)
    seen = set()
    index = []
    counters = {"runs": 0, "kept": 0, "dup": 0}
    carry = b""
    total_read = 0
    with open(DUMP, "rb") as f:
        while True:
            chunk = f.read(READ)
            if not chunk:
                break
            total_read += len(chunk)
            data = carry + chunk
            runs = list(RUN_RE.finditer(data))
            carry = b""
            for i, m in enumerate(runs):
                run = m.group(0)
                # if the last run touches the end of this buffer it may continue -> carry it
                if i == len(runs) - 1 and m.end() == len(data):
                    if len(run) < MAX_RUN:
                        carry = run
                        continue
                process_run(run, seen, index, counters)
            sys.stdout.write(f"\r  read {total_read//(1024*1024)}MB  kept {counters['kept']}  dup {counters['dup']}   ")
            sys.stdout.flush()
    if carry:
        process_run(carry, seen, index, counters)
    with open(os.path.join(OUTDIR, "index.tsv"), "w", encoding="utf-8") as fh:
        fh.write("sha1\tbytes\tscore\tguessed_name\tfile\tpreview\n")
        fh.write("\n".join(index))
    print(f"\n\nDONE: scanned {total_read//(1024*1024)}MB, printable runs {counters['runs']}, "
          f"unique Lua blocks kept {counters['kept']}, dupes skipped {counters['dup']}")
    named = sum(1 for line in index if not line.split('\t')[3] == '-')
    print(f"blocks with a guessed module name: {named}")
    print(f"output dir: {OUTDIR}")

if __name__ == "__main__":
    main()
