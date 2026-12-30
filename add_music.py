"""Build an iPod disk image holding the MP3s in a folder.

    pip install mutagen
    python add_music.py            (reads .\\music)
    python add_music.py D:\\Songs
"""
import os
import random
import struct
import sys

from mutagen.mp3 import MP3
from mutagen.easyid3 import EasyID3

DISK = "ipod_disk.img"
SEC, SPC, RESERVED, PART = 512, 8, 32, 63
CLUSTER = SEC * SPC
EOC = 0x0FFFFFFF


# ---------------- iTunesDB ----------------
def chunk(tag, header_len, fields, body=b"", third=None):
    """Header is tag, header length, total length (or a count), then fields at given offsets."""
    h = bytearray(header_len)
    struct.pack_into("<4sII", h, 0, tag, header_len,
                     header_len + len(body) if third is None else third)
    for offset, fmt, value in fields:
        struct.pack_into("<" + fmt, h, offset, value)
    return bytes(h) + body


def string_mhod(kind, text):
    raw = text.encode("utf-16-le")
    return chunk(b"mhod", 24, [(12, "I", kind)], struct.pack("<IIII", 1, len(raw), 1, 0) + raw)


def build_itunesdb(songs):
    tracks, items = [], []
    for s in songs:
        mhods = b"".join(string_mhod(k, v) for k, v in (
            (1, s["title"]), (4, s["artist"]), (3, s["album"]),
            (6, "MPEG audio file"), (2, s["location"])))
        dbid = random.getrandbits(63)
        tracks.append(chunk(b"mhit", 156, [
            (12, "I", 5), (16, "I", s["id"]), (20, "I", 1), (24, "I", 0x4D503320),
            (29, "B", 1), (36, "I", s["size"]), (40, "I", s["ms"]), (44, "I", s["track"]),
            (56, "I", s["kbps"]), (60, "I", s["hz"] << 16), (112, "Q", dbid)], mhods))
        position = chunk(b"mhod", 24, [(12, "I", 100)], struct.pack("<I16x", s["id"]))
        items.append(chunk(b"mhip", 76, [(12, "I", 1), (20, "I", s["id"] + 1000),
                                         (24, "I", s["id"])], position))

    mhlt = chunk(b"mhlt", 92, [], third=len(tracks)) + b"".join(tracks)
    master = chunk(b"mhyp", 108, [(12, "I", 1), (16, "I", len(items)), (20, "B", 1),
                                  (28, "Q", random.getrandbits(63))],
                   string_mhod(1, "iPod") + b"".join(items))
    podcasts = chunk(b"mhyp", 108, [(12, "I", 1), (16, "I", 0), (28, "Q", random.getrandbits(63)),
                                    (42, "H", 1)], string_mhod(1, "Podcasts"))  # Empty on purpose
    mhlp = chunk(b"mhlp", 92, [], third=2) + master + podcasts
    # Tracks, then the podcast list (the firmware crashes without it), then playlists
    sets = b"".join(chunk(b"mhsd", 96, [(12, "I", kind)], body)
                    for kind, body in ((1, mhlt), (3, mhlp), (2, mhlp)))
    return chunk(b"mhbd", 104, [(12, "I", 1), (16, "I", 0x0D), (20, "I", 3),
                                (24, "Q", random.getrandbits(63)), (32, "H", 2)], sets)


# ---------------- FAT32 ----------------
def short_entry(name11, attr, cluster, size):
    e = bytearray(32)
    e[0:11] = name11
    e[11] = attr
    struct.pack_into("<H", e, 20, cluster >> 16)
    struct.pack_into("<HHHI", e, 22, 0, 0x5B9C, cluster & 0xFFFF, size)
    return bytes(e)


def dir_entries(name, number, attr, cluster, size):
    """Long-filename entries followed by the 8.3 entry."""
    base, _, ext = name.upper().partition(".")
    alias = f"{base[:6]}~{number}" if len(base) > 8 or name != name.upper() else base
    name11 = (alias.ljust(8) + ext[:3].ljust(3)).encode("ascii")
    check = 0
    for c in name11:
        check = (((check & 1) << 7) + (check >> 1) + c) & 0xFF
    chars = [ord(c) for c in name] + [0]
    while len(chars) % 13:
        chars.append(0xFFFF)
    out = []
    count = len(chars) // 13
    for i in range(count, 0, -1):
        p = struct.pack("<13H", *chars[(i - 1) * 13:i * 13])
        out.append(bytes([i | (0x40 if i == count else 0)]) + p[0:10] + bytes([0x0F, 0, check])
                   + p[10:22] + b"\0\0" + p[22:26])
    return b"".join(out) + short_entry(name11, attr, cluster, size)


class Disk:
    def __init__(self, path, size_bytes):
        self.total = size_bytes // SEC
        part = self.total - PART
        self.spf = ((part // SPC + 2) * 4 + SEC - 1) // SEC
        self.data_start = PART + RESERVED + 2 * self.spf
        self.clusters = (self.total - self.data_start) // SPC
        self.fat = [0x0FFFFFF8, EOC]
        self.f = open(path, "wb")
        self.f.truncate(self.total * SEC)

    def write_at(self, sector, data):
        self.f.seek(sector * SEC)
        self.f.write(data)

    def alloc(self, length):
        n = max(1, (length + CLUSTER - 1) // CLUSTER)
        first = len(self.fat)
        if first + n > self.clusters + 2:
            raise SystemExit("Disk full")
        self.fat += list(range(first + 1, first + n)) + [EOC]
        return first

    def put(self, cluster, data):
        self.write_at(self.data_start + (cluster - 2) * SPC, data)

    def folder(self, tree, parent, is_root=False):
        """tree maps name -> bytes (file) or dict (folder). Returns the folder's cluster."""
        needed = 64 + sum(32 * (len(n) // 13 + 2) for n in tree)
        me = self.alloc(needed)
        body = b""
        if not is_root:
            body = (short_entry(b".          ", 0x10, me, 0)
                    + short_entry(b"..         ", 0x10, parent, 0))
        for number, (name, content) in enumerate(tree.items(), 1):
            if isinstance(content, dict):
                child = self.folder(content, 0 if is_root else me)
                body += dir_entries(name, number % 10, 0x10, child, 0)
            else:
                cluster = self.alloc(len(content))
                self.put(cluster, content)
                body += dir_entries(name, number % 10, 0x20, cluster, len(content))
        self.put(me, body)
        return me

    def finish(self):
        part = self.total - PART
        mbr = bytearray(SEC)
        struct.pack_into("<BBBBBBBBII", mbr, 446, 0, 1, 1, 0, 0x0B, 254, 255, 255, PART, part)
        mbr[510:512] = b"\x55\xAA"
        self.write_at(0, mbr)
        boot = bytearray(SEC)
        boot[0:11] = b"\xEB\x58\x90MSDOS5.0"
        struct.pack_into("<HBHBHHBHHHII", boot, 11, SEC, SPC, RESERVED, 2, 0, 0, 0xF8, 0,
                         63, 255, PART, part)
        struct.pack_into("<IHHIHH", boot, 36, self.spf, 0, 0, 2, 1, 6)
        boot[64], boot[66] = 0x80, 0x29
        struct.pack_into("<I", boot, 67, 0x12345678)
        boot[71:90] = b"IPOD       FAT32   "
        boot[510:512] = b"\x55\xAA"
        info = bytearray(SEC)
        struct.pack_into("<I", info, 0, 0x41615252)
        struct.pack_into("<III", info, 484, 0x61417272,
                         self.clusters - (len(self.fat) - 2), len(self.fat))
        info[510:512] = b"\x55\xAA"
        for base in (PART, PART + 6):  # Main and backup copies
            self.write_at(base, boot)
            self.write_at(base + 1, info)
        fat = struct.pack(f"<{len(self.fat)}I", *self.fat)
        self.write_at(PART + RESERVED, fat)
        self.write_at(PART + RESERVED + self.spf, fat)
        self.f.close()


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else "music"
    if not os.path.isdir(folder):
        raise SystemExit(f"Make a folder called '{folder}' and put MP3 files in it.")

    songs, files = [], {}
    for name in sorted(os.listdir(folder)):
        if not name.lower().endswith(".mp3"):
            continue
        path = os.path.join(folder, name)
        try:
            info = MP3(path).info
            try:
                tags = EasyID3(path)
            except Exception:
                tags = {}
            with open(path, "rb") as f:
                data = f.read()
        except Exception as e:
            print(f"Skipped {name}: {e}")
            continue
        number = len(songs) + 1
        short = f"S{number:04d}.MP3"
        track = tags.get("tracknumber", ["0"])[0].split("/")[0]
        files[short] = data
        songs.append({
            "id": number, "size": len(data), "ms": int(info.length * 1000),
            "kbps": info.bitrate // 1000, "hz": info.sample_rate,
            "track": int(track) if track.isdigit() else 0,
            "title": tags.get("title", [os.path.splitext(name)[0]])[0],
            "artist": tags.get("artist", ["Unknown Artist"])[0],
            "album": tags.get("album", ["Unknown Album"])[0],
            "location": f":iPod_Control:Music:F00:{short}",
        })
        print(f"  + {songs[-1]['artist']} - {songs[-1]['title']}")

    needed = sum(s["size"] for s in songs)
    size = max(512 * 1024 * 1024, int(needed * 1.2) + 64 * 1024 * 1024)

    disk = Disk(DISK + ".new", size)
    disk.folder({"iPod_Control": {"Device": {}, "iTunes": {"iTunesDB": build_itunesdb(songs)},
                                  "Music": {"F00": files}}}, 0, is_root=True)
    disk.finish()

    if os.path.exists(DISK):
        os.replace(DISK, DISK + ".bak")
    os.replace(DISK + ".new", DISK)
    if os.path.exists(DISK + ".state"):
        os.remove(DISK + ".state")  # The old save belongs to the old disk
    print(f"Done: {len(songs)} songs on {DISK}. Now run the emulator.")


if __name__ == "__main__":
    main()
