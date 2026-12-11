# project: basilica (lua-extract), Python 3.12 (D:\Tools\venv, needs numpy + pycryptodome).
# Self-verifying FAES key brute force: scan the decrypted exe for key-shaped 32-byte windows
# (few zero bytes, many high bytes = looks random, not ASCII/code), then test each as an
# AES-256-ECB key against the encrypted index of every encrypted pak. A correct key decrypts
# the index to a valid UE mount point (int32 length then "../..."), which is the ground truth.
import struct, glob, os
import numpy as np
from Crypto.Cipher import AES

EXES = [
    r"F:\JB_Testing\SilverPalaceClient-Win64-Shipping.decrypted.iat.exe",
    r"D:\Downloads\SilverPalaceClient-Win64-Shipping.decrypted.iat (1).exe",
]
PAKS = glob.glob(r"E:\SilverPalaceLauncherGoogle\Game\Silver Palace Google\SilverPalace\Content\Paks\*.pak")
MAGIC = 0x5A6F12E1

def pak_targets():
    out = []
    for pak in PAKS:
        with open(pak, "rb") as f:
            data = f.read()
        tail = data[-256:]
        m = None
        for i in range(len(tail) - 4):
            if struct.unpack_from("<I", tail, i)[0] == MAGIC:
                m = len(data) - 256 + i; break
        if m is None:
            continue
        enc_flag = data[m-1]
        idx_off = struct.unpack_from("<Q", data, m+8)[0]
        if not enc_flag:
            continue
        out.append((os.path.basename(pak), data[idx_off:idx_off+16]))
    return out

def looks_valid(dec16):
    strlen = struct.unpack_from("<i", dec16, 0)[0]
    if 0 < strlen < 512:
        rest = dec16[4:8]
        return rest[:1] in (b"/", b".") or b"../" in dec16
    if -512 < strlen < 0:  # UTF-16 mount point
        return dec16[4:6] in (b"/\x00", b".\x00")
    return False

def scan_exe(EXE, targets):
    print(f"\n===== scanning {os.path.basename(EXE)} =====")
    with open(EXE, "rb") as f:
        raw = f.read()
    a = np.frombuffer(raw, dtype=np.uint8)
    n = len(a)
    print(f"exe size: {n} bytes, scanning key-shaped 32-byte windows...")

    is_zero = (a == 0).astype(np.int32)
    is_high = (a >= 128).astype(np.int32)
    cz = np.concatenate(([0], np.cumsum(is_zero)))
    ch = np.concatenate(([0], np.cumsum(is_high)))
    W = 32
    starts = np.arange(0, n - W, 4)  # 4-byte-aligned candidate offsets
    zero_win = cz[starts + W] - cz[starts]
    high_win = ch[starts + W] - ch[starts]
    mask = (zero_win <= 2) & (high_win >= 8)
    cand = starts[mask]
    print(f"candidate key windows after entropy filter: {len(cand)}")

    ciphers = [(name, c16) for name, c16 in targets]
    hits = []
    tested = 0
    seen = set()
    for off in cand.tolist():
        key = raw[off:off+W]
        if key in seen:
            continue
        seen.add(key)
        tested += 1
        for name, c16 in ciphers:
            dec = AES.new(key, AES.MODE_ECB).decrypt(c16)
            if looks_valid(dec):
                hits.append((name, off, key.hex().upper(), dec))
                print(f"\n>>> HIT <<< pak={name} exe_off=0x{off:x}")
                print(f"    key(hex)={key.hex().upper()}")
                import base64 as _b
                print(f"    key(b64)={_b.b64encode(key).decode()}")
                print(f"    decrypted index head={dec!r}")
    print(f"unique keys tested: {tested}, hits: {len(hits)}")
    return hits

def main():
    targets = pak_targets()
    print(f"encrypted paks to test against: {[t[0] for t in targets]}")
    all_hits = []
    for exe in EXES:
        if os.path.exists(exe):
            all_hits += scan_exe(exe, targets)
        else:
            print(f"\n(skip, not found: {exe})")
    print(f"\n==== TOTAL hits across all exes: {len(all_hits)} ====")
    if not all_hits:
        print("no embedded 32-byte key decrypts any pak (key likely runtime-derived / server-delivered)")

if __name__ == "__main__":
    main()
