# Test the recovered FAES key against every encrypted pak index in a folder, AES-256-ECB.
import struct, glob, os
from Crypto.Cipher import AES

KEY = bytes.fromhex("214A1B26A34224B5EA4667DE66184A19A1850752CA3FC4F1AA2829C6E334DBF2")
PAKS = glob.glob(r"E:\SilverPalaceLauncherGoogle\Game\Silver Palace Google\SilverPalace\Content\Paks\*.pak")
MAGIC = 0x5A6F12E1

def find_magic(data):
    tail = data[-256:]
    for i in range(len(tail) - 4):
        if struct.unpack_from("<I", tail, i)[0] == MAGIC:
            return len(data) - 256 + i
    return None

for pak in PAKS:
    with open(pak, "rb") as f:
        data = f.read()
    name = os.path.basename(pak)
    m = find_magic(data)
    if m is None:
        print(f"{name}: no magic"); continue
    enc_flag = data[m-1]
    version = struct.unpack_from("<I", data, m+4)[0]
    idx_off = struct.unpack_from("<Q", data, m+8)[0]
    idx_size = struct.unpack_from("<Q", data, m+16)[0]
    print(f"\n=== {name} ===")
    print(f"  version={version} bEncryptedIndex={enc_flag} IndexOffset={idx_off} IndexSize={idx_size}")
    if not enc_flag:
        print("  (index not encrypted)"); continue
    enc = data[idx_off: idx_off + ((idx_size + 15)//16)*16]
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(enc)
    strlen = struct.unpack_from("<i", dec, 0)[0]
    print(f"  decrypted mount-FString len field: {strlen}")
    if 0 < strlen < 1024:
        txt = dec[4:4+strlen].split(b'\x00')[0].decode('ascii','replace')
        num = struct.unpack_from("<i", dec, 4+strlen)[0]
        print(f"  mount point: {txt!r}  NumEntries: {num}")
        print(f"  >>> {name}: KEY WORKS <<<" if txt.startswith('../') and 0<=num<2_000_000 else "  (looks wrong)")
    else:
        print(f"  first16: {dec[:16].hex()}  -> key does not fit this pak")
