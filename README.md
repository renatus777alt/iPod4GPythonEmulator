# iPod 4G Emulator

An experimental emulator for the monochrome iPod 4th generation (PortalPlayer PP5020), written in Python with [Unicorn](https://www.unicorn-engine.org/) and pygame. It boots Apple's original firmware to a working menu you can click around in.

> **Status:** a hobby project and a work in progress. **There is no audio playback yet.**

## What works

- Booting the original firmware from an `.ipsw` file
- The 160×128 grayscale screen
- Click wheel and buttons, with keyboard or mouse
- A virtual hard drive saved as a disk image
- Importing your own MP3s so they appear in the Music menus

## What doesn't

- Sound. Songs show up, but they don't play.
- Much of the PP5020 hardware is only partly emulated, so some screens may freeze or crash.

## Requirements

- Python 3.12 (developed on Windows)
- An iPod 4G firmware file (tested with `iPod_4.3.1.1.ipsw`)

```
pip install unicorn pygame mutagen
```

**The firmware is not included.** It belongs to Apple, so you need to supply your own copy. Put the `.ipsw` in the same folder as the emulator.

## Quick start

```
python ipod4g_emu.py
```

You can also give the firmware path: `python ipod4g_emu.py path/to/firmware.ipsw`

The first boot takes a while, and the screen stays blank until the firmware draws its first menu.

## Adding music

1. Create a folder called `music` and put MP3 files in it.
2. Close the emulator.
3. Run:

```
python add_music.py
python ipod4g_emu.py
```

You can point it at another folder with `python add_music.py D:\Songs`.

This **rebuilds the whole disk**, so settings such as the language are reset. The previous disk is kept as `ipod_disk.img.bak`. The new disk is at least 512 MB.

## Connect the iPod disk to PC

You can convert the disk into a .vhd file. Here's how.
Run this:
```
python connect.py
```
Then run the emulator like this:
```
python ipod4g_emu.py --disk ipod_disk.vhd
```

## Controls

| Action | Keyboard | Mouse |
|---|---|---|
| Select | Enter | Center button |
| Menu / back | M or Esc | MENU |
| Play / pause | Space | `>\|\|` |
| Previous / next | Left / Right | `\|<<` / `>>\|` |
| Scroll | Up / Down | Mouse wheel, or drag around the ring |
| Power off (holds Play) | P | |
| Hold switch | H | |
| Reset | R | |

Press **P** and wait for the screen to go blank before closing the window. This gives the firmware a chance to save its settings.

## Options

| Option | Purpose |
|---|---|
| `--disk PATH` | Use a different disk image (default `ipod_disk.img`) |
| `--headless` | Run without a window |
| `--debug` | Write diagnostic logs |
| `--verbose` | Print hardware register access |
| `--no-cop` | Disable the second processor core |

Run `python ipod4g_emu.py --help` for the full list.

## Disclaimer

This project is not affiliated with or endorsed by Apple. iPod is a trademark of Apple Inc.
