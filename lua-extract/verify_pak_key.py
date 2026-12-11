# Verify the recovered FAES key against the ScriptRelease pak: parse the legacy pak footer,
# AES-256-ECB decrypt the encrypted index, and check the mount point / entry count look sane.
import struct
import sys
from Crypto.Cipher import AES

KEY = bytes.fromhex("214A1B26A34224B5EA4667DE66184A19A1850752CA3FC4F1AA2829C6E334DBF2")
PAK = r"E:\SilverPalaceLauncherGoogle\Game\Silver Palace Google\SilverPalace\Content\Paks\pakchunk0_ScriptRelease-WindowsClient.pak"

MAGIC = 0x5A6F12E1

def read_footer(data):
    # Try common footer sizes for pak versions; v11 footer is 221 bytes incl. compression names.
    for footer_size in (221, 205, 204, 0xCD, 0xCB, 0xAC, 0x8D):
        off = len(data) - footer_size
        if off < 0:
            continue
        # magic sits at a fixed offset from the end depending on layout; scan a small window
    # Simpler: scan the last 256 bytes for the magic little-endian.
    tail = data[-256:]
    for i in range(len(tail) - 4):
        if struct.unpack_from("<I", tail, i)[0] == MAGIC:
            return len(data) - 256 + i
    return None

def main():
    with open(PAK, "rb") as f:
        data = f.read()
    print(f"pak size: {len(data)}")
    magic_off = read_footer(data)
    if magic_off is None:
        print("magic not found"); sys.exit(1)
    print(f"magic @ file offset {magic_off} (0x{magic_off:x})")
    # Layout right after magic (v8a+): EncryptionKeyGuid(16) bEncryptedIndex(1) Magic(4) Version(4)
    #   IndexOffset(8) IndexSize(8) IndexHash(20) ...
    # The GUID+flag sit BEFORE magic. Reconstruct from magic position.
    guid = data[magic_off-17:magic_off-1]
    enc_flag = data[magic_off-1]
    version = struct.unpack_from("<I", data, magic_off+4)[0]
    index_offset = struct.unpack_from("<Q", data, magic_off+8)[0]
    index_size = struct.unpack_from("<Q", data, magic_off+16)[0]
    print(f"version={version} bEncryptedIndex={enc_flag} EncryptionKeyGuid={guid.hex()}")
    print(f"IndexOffset={index_offset} IndexSize={index_size}")

    enc = data[index_offset:index_offset + ((index_size + 15)//16)*16]
    print(f"encrypted index bytes read: {len(enc)}")
    dec = AES.new(KEY, AES.MODE_ECB).decrypt(enc)

    # Legacy pak index starts with: MountPoint FString (int32 len + chars), then NumEntries int32.
    strlen = struct.unpack_from("<i", dec, 0)[0]
    print(f"\n[decrypted index head]")
    print(f"mount-point FString length field: {strlen}")
    if -4096 < strlen < 4096 and strlen != 0:
        if strlen > 0:
            s = dec[4:4+strlen]
            try: txt = s.split(b'\x00')[0].decode('ascii', 'replace')
            except Exception: txt = repr(s[:64])
        else:
            s = dec[4:4+(-strlen)*2]
            txt = s.decode('utf-16-le', 'replace').split('\x00')[0]
        print(f"mount point: {txt!r}")
        num_off = 4 + (strlen if strlen > 0 else (-strlen)*2)
        num_entries = struct.unpack_from("<i", dec, num_off)[0]
        print(f"NumEntries: {num_entries}")
        ok = txt.startswith("../") or txt.startswith("/") or "Mount" in txt or txt == "../../../"
        print(f"\n>>> KEY {'CONFIRMED' if (0 <= num_entries < 2_000_000 and ok) else 'LIKELY-WRONG'} <<<")
    else:
        print("mount-point length field implausible -> key likely wrong")
        print("first 32 decrypted bytes:", dec[:32].hex())

if __name__ == "__main__":
    main()
