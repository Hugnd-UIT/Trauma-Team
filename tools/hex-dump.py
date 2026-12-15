import os
import sys
import struct


def dump(vhd="tests/tests.vhd", img="test.img"):
    if not os.path.exists(vhd):
        print(f"[!] VHD not found: {vhd}")
        return False

    # Inspect VHD partition
    print(f"[*] Dumping VHD: {vhd} -> {img} ...")
    with open(vhd, "rb") as fin:
        mbr = fin.read(512)
        start_lba = struct.unpack_from("<I", mbr, 0x1BE + 8)[0]
        sectors = struct.unpack_from("<I", mbr, 0x1BE + 12)[0]

        if start_lba > 0 and sectors > 0:
            total = sectors * 512
            fin.seek(start_lba * 512)
            print(f"[+] Found Partition 1: Start LBA={start_lba}, Size={total} bytes (~{total / (1024 * 1024):.1f} MB)")
        else:
            total = os.path.getsize(vhd) - 512
            fin.seek(0)
            print(f"[+] Raw VHD Image Size: {total} bytes")

        # Stream raw image
        with open(img, "wb") as fout:
            left = total
            while left > 0:
                chunk = fin.read(min(left, 1048576))
                if not chunk:
                    break
                fout.write(chunk)
                left -= len(chunk)

    print(f"[+] Successfully exported {img} ({os.path.getsize(img)} bytes)!")
    return True


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "tests/tests.vhd"
    dst = sys.argv[2] if len(sys.argv) > 2 else "test.img"
    dump(src, dst)
