"""Turn ipod_disk.img into ipod_disk.vhd, which Windows can open as a drive.

A fixed-size VHD is just the raw disk followed by a 512-byte footer.
Run this once, with the emulator closed.
"""
import os
import struct
import uuid

IMG, VHD = "ipod_disk.img", "ipod_disk.vhd"


def footer(size):
    sectors = min(size // 512, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        spt, heads = 255, 16
        cth = sectors // spt
    else:
        spt = 17
        cth = sectors // spt
        heads = max((cth + 1023) // 1024, 4)
        if cth >= heads * 1024 or heads > 16:
            spt, heads = 31, 16
            cth = sectors // spt
        if cth >= heads * 1024:
            spt, heads = 63, 16
            cth = sectors // spt
    f = bytearray(512)
    struct.pack_into(">8sIIQI4sI4sQQHBBI", f, 0, b"conectix", 2, 0x00010000,
                     0xFFFFFFFFFFFFFFFF, 0, b"py  ", 0x00010000, b"Wi2k",
                     size, size, cth // heads, heads, spt, 2)
    f[68:84] = uuid.uuid4().bytes
    struct.pack_into(">I", f, 64, ~sum(f) & 0xFFFFFFFF)
    return bytes(f)


def main():
    if not os.path.exists(IMG):
        raise SystemExit(f"{IMG} not found. Run add_music.py first.")
    if os.path.exists(VHD):
        os.replace(VHD, VHD + ".bak")
    size = os.path.getsize(IMG)
    with open(IMG, "ab") as f:
        f.write(footer(size))
    os.rename(IMG, VHD)
    print(f"Made {VHD}.")
    print("Double-click it to open the iPod as a drive. Eject it before starting the emulator:")
    print(f"  python ipod4g_emu.py --disk {VHD}")


if __name__ == "__main__":
    main()
