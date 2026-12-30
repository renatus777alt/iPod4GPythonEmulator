import argparse
import collections
import ctypes
import math
import os
import queue
import struct
import sys
import threading
import time
import zipfile

import pygame
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_ARM_REG_SPSR,
)

# ---------------------------------------------------------------------------
# PP5020 Constants & Interrupt Bits
# ---------------------------------------------------------------------------
SDRAM_SIZE = 32 * 1024 * 1024
FLASH_SIZE = 1 * 1024 * 1024
IRAM_SIZE = 128 * 1024

SDRAM_ALIASES = (
    0x00000000,
    0x04000000,
    0x10000000,
    0x14000000,
    0x80000000,
    0x84000000,
    0x90000000,
    0x94000000,
)

# Bank 0 IRQs
IRQ_TIMER1 = 1 << 0
IRQ_TIMER2 = 1 << 1
IRQ_IDE = 1 << 23
IRQ_HI_INT = 1 << 30

# Bank 1 IRQs (HI_IRQ). The click wheel shares the I2C line.
HI_IRQ_I2C = 1 << 8

# IDE0_CFG: bit 3 is the controller's "drive raised INTRQ" flag
IDE_CFG_ADDR = 0xC3000028
IDE_CFG_INTRQ = 1 << 3

# LCD Geometry (iPod 4G Monochrome 160x128, 4-shade grayscale)
LCD_W = 160
LCD_H = 128
LCD_SCALE = 3

# Click wheel positions per revolution
WHEEL_COUNT = 96


# ---------------------------------------------------------------------------
# Compact ARM32 Disassembler (for diagnostics & tracing)
# ---------------------------------------------------------------------------
_COND_NAMES = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "", "nv",
)
_DP_OPS = (
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc",
    "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn",
)
_SHIFT_NAMES = ("lsl", "lsr", "asr", "ror")


def _reg_name(r):
    return {13: "sp", 14: "lr", 15: "pc"}.get(r, f"r{r}")


def _ror32(val, shift):
    if shift == 0:
        return val
    return ((val >> shift) | (val << (32 - shift))) & 0xFFFFFFFF


def _reg_list_str(mask):
    regs = [_reg_name(i) for i in range(16) if mask & (1 << i)]
    return "{" + ", ".join(regs) + "}"


def disasm_arm32(insn, pc):
    cond = (insn >> 28) & 0xF
    cs = _COND_NAMES[cond]

    if cond == 0xF:
        return f".word 0x{insn:08X}"
    if (insn & 0x0FFFFFF0) == 0x012FFF10:
        return f"bx{cs} {_reg_name(insn & 0xF)}"
    if (insn & 0x0FFFFFF0) == 0x012FFF30:
        return f"blx{cs} {_reg_name(insn & 0xF)}"

    # Branch / Branch with Link
    if ((insn >> 25) & 0x7) == 0x5:
        l_bit = (insn >> 24) & 1
        imm24 = insn & 0x00FFFFFF
        if imm24 & 0x00800000:
            imm24 -= 0x01000000
        target = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
        return f"{'bl' if l_bit else 'b'}{cs} 0x{target:08X}"

    # Block Data Transfer (LDM / STM)
    if ((insn >> 25) & 0x7) == 0x4:
        p = (insn >> 24) & 1
        u = (insn >> 23) & 1
        s = (insn >> 22) & 1
        w = (insn >> 21) & 1
        l = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        mode = ("da", "ia", "db", "ib")[(p << 1) | u]
        op = "ldm" if l else "stm"
        wb = "!" if w else ""
        caret = "^" if s else ""
        return f"{op}{mode}{cs} {_reg_name(rn)}{wb}, {_reg_list_str(insn & 0xFFFF)}{caret}"

    # Single Data Transfer (LDR / STR / LDRB / STRB)
    if ((insn >> 26) & 0x3) == 0x1:
        i = (insn >> 25) & 1
        p = (insn >> 24) & 1
        u = (insn >> 23) & 1
        b = (insn >> 22) & 1
        w = (insn >> 21) & 1
        l = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF
        op = ("ldr" if l else "str") + ("b" if b else "") + cs
        sign = "+" if u else "-"
        wb = "!" if w else ""
        if i == 0:
            off = insn & 0xFFF
            if p:
                if off == 0:
                    return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}]{wb}"
                return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}, #{sign}0x{off:X}]{wb}"
            return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}], #{sign}0x{off:X}"
        rm = insn & 0xF
        st = (insn >> 5) & 3
        sa = (insn >> 7) & 0x1F
        sh = f", {_SHIFT_NAMES[st]} #{sa}" if (sa or st) else ""
        if p:
            return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}, {sign}{_reg_name(rm)}{sh}]{wb}"
        return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}], {sign}{_reg_name(rm)}{sh}"

    # Data Processing & Misc
    if ((insn >> 26) & 0x3) == 0x0:
        i = (insn >> 25) & 1
        op_idx = (insn >> 21) & 0xF
        s = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF

        # MRS / MSR
        if (insn & 0x0FBF0FFF) == 0x010F0000:
            r = "spsr" if (insn & 0x00400000) else "cpsr"
            return f"mrs{cs} {_reg_name(rd)}, {r}"
        if (insn & 0x0DB0F000) == 0x0120F000:
            r = "spsr" if (insn & 0x00400000) else "cpsr"
            if i:
                imm = _ror32(insn & 0xFF, ((insn >> 8) & 0xF) * 2)
                return f"msr{cs} {r}_fc, #0x{imm:X}"
            return f"msr{cs} {r}_fc, {_reg_name(insn & 0xF)}"

        # Multiply
        if i == 0 and (insn & 0x0FC000F0) == 0x00000090:
            a = (insn >> 21) & 1
            rm = insn & 0xF
            rs = (insn >> 8) & 0xF
            sf = "s" if s else ""
            if a:
                return f"mla{cs}{sf} {_reg_name(rn)}, {_reg_name(rm)}, {_reg_name(rs)}, {_reg_name(rd)}"
            return f"mul{cs}{sf} {_reg_name(rn)}, {_reg_name(rm)}, {_reg_name(rs)}"

        # Halfword / Signed transfer
        if i == 0 and (insn & 0x90) == 0x90 and (insn & 0x60) != 0:
            p = (insn >> 24) & 1
            u = (insn >> 23) & 1
            imm_flag = (insn >> 22) & 1
            w = (insn >> 21) & 1
            l = (insn >> 20) & 1
            suf = {1: "h", 2: "sb", 3: "sh"}.get((insn >> 5) & 3, "")
            op = ("ldr" if l else "str") + suf + cs
            sign = "+" if u else "-"
            if imm_flag:
                off = ((insn >> 4) & 0xF0) | (insn & 0xF)
                idx = f"#{sign}0x{off:X}"
            else:
                idx = f"{sign}{_reg_name(insn & 0xF)}"
            if p:
                wb = "!" if w else ""
                return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}, {idx}]{wb}"
            return f"{op} {_reg_name(rd)}, [{_reg_name(rn)}], {idx}"

        if i:
            imm = _ror32(insn & 0xFF, ((insn >> 8) & 0xF) * 2)
            op2 = f"#0x{imm:X}"
        else:
            rm = insn & 0xF
            st = (insn >> 5) & 3
            if (insn >> 4) & 1:
                rs = (insn >> 8) & 0xF
                op2 = f"{_reg_name(rm)}, {_SHIFT_NAMES[st]} {_reg_name(rs)}"
            else:
                sa = (insn >> 7) & 0x1F
                if sa == 0 and st == 0:
                    op2 = _reg_name(rm)
                else:
                    op2 = f"{_reg_name(rm)}, {_SHIFT_NAMES[st]} #{sa}"

        op_name = _DP_OPS[op_idx]
        if op_idx in (0x8, 0x9, 0xA, 0xB):
            return f"{op_name}{cs} {_reg_name(rn)}, {op2}"
        s_str = "s" if s else ""
        if op_idx in (0xD, 0xF):
            return f"{op_name}{cs}{s_str} {_reg_name(rd)}, {op2}"
        return f"{op_name}{cs}{s_str} {_reg_name(rd)}, {_reg_name(rn)}, {op2}"

    return f".word 0x{insn:08X}"


# ---------------------------------------------------------------------------
# Virtual ATA Disk & PP5020 IDE Controller
# ---------------------------------------------------------------------------
class VirtualATADisk:
    SECTOR_SIZE = 512

    def __init__(self, disk_path=None, total_sectors=262144):
        self.disk_path = disk_path
        self.total_sectors = total_sectors
        self.sectors = {}
        self.file = None
        if disk_path and not os.path.exists(disk_path):
            # First run: build the blank iPod disk and keep it in a file
            self._init_virtual_ipod_disk()
            with open(disk_path, "wb") as f:
                f.truncate(total_sectors * self.SECTOR_SIZE)
                for lba, data in self.sectors.items():
                    f.seek(lba * self.SECTOR_SIZE)
                    f.write(data)
            self.sectors = {}
            print(f"[ATA] Created new disk image: {disk_path}")
        if disk_path:
            size = os.path.getsize(disk_path)
            self.total_sectors = max(1, size // self.SECTOR_SIZE)
            self.file = open(disk_path, "r+b")
            print(f"[ATA] Mounted disk image: {disk_path} ({self.total_sectors} sectors)")
        else:
            self._init_virtual_ipod_disk()

    def _init_virtual_ipod_disk(self):
        # Minimal MBR + FAT32 boot sector so firmware sees a plausible disk
        mbr = bytearray(512)
        part1_start = 63
        part1_size = self.total_sectors - part1_start
        struct.pack_into(
            "<BBBBBBBBII", mbr, 446,
            0x00, 1, 1, 0, 0x0B, 254, 255, 255, part1_start, part1_size,
        )
        mbr[510] = 0x55
        mbr[511] = 0xAA
        self.sectors[0] = bytes(mbr)

        bpb = bytearray(512)
        bpb[0:3] = b"\xEB\x58\x90"
        bpb[3:11] = b"MSDOS5.0"
        reserved_secs = 32
        fats = 2
        secs_per_fat = 1024
        secs_per_cluster = 8
        struct.pack_into(
            "<HBHBHHBHHHII", bpb, 11,
            512, secs_per_cluster, reserved_secs, fats, 0, 0, 0xF8, 0,
            63, 255, part1_start, part1_size,
        )
        struct.pack_into("<IHHIHH", bpb, 36, secs_per_fat, 0, 0, 2, 1, 6)
        bpb[64] = 0x80
        bpb[66] = 0x29
        struct.pack_into("<I", bpb, 67, 0x12345678)
        bpb[71:82] = b"IPOD       "
        bpb[82:90] = b"FAT32   "
        bpb[510] = 0x55
        bpb[511] = 0xAA
        self.sectors[part1_start] = bytes(bpb)

        fat0 = bytearray(512)
        struct.pack_into("<III", fat0, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)
        fat1_lba = part1_start + reserved_secs
        fat2_lba = fat1_lba + secs_per_fat
        self.sectors[fat1_lba] = bytes(fat0)
        self.sectors[fat2_lba] = bytes(fat0)

        root_lba = fat2_lba + secs_per_fat
        root = bytearray(512)
        root[0:11] = b"IPOD_CTRL  "
        root[11] = 0x10
        struct.pack_into("<HI", root, 26, 0, 0)
        self.sectors[root_lba] = bytes(root)

    def read_sector(self, lba):
        if self.file is not None:
            if 0 <= lba < self.total_sectors:
                self.file.seek(lba * self.SECTOR_SIZE)
                data = self.file.read(self.SECTOR_SIZE)
                return data.ljust(self.SECTOR_SIZE, b"\x00")
            return b"\x00" * self.SECTOR_SIZE
        return self.sectors.get(lba, b"\x00" * self.SECTOR_SIZE)

    def write_sector(self, lba, data):
        data = bytes(data)[: self.SECTOR_SIZE].ljust(self.SECTOR_SIZE, b"\x00")
        if self.file is not None:
            if 0 <= lba < self.total_sectors:
                self.file.seek(lba * self.SECTOR_SIZE)
                self.file.write(data)
                self.file.flush()
        else:
            self.sectors[lba] = data


class PP5020ATA:
    def __init__(self, emu, disk):
        self.emu = emu
        self.disk = disk
        self.cmd_count = 0
        self.cmd_log = collections.deque(maxlen=20)
        self.first_mmio = []
        self.last_mmio = collections.deque(maxlen=20)
        self.mmio_pcs = collections.Counter()
        self.reset()

    def reset(self):
        self.cfg_regs = {}
        self.feature = 0
        self.error = 0
        self.sector_count = 1
        self.lba_low = 1
        self.lba_mid = 0
        self.lba_high = 0
        self.drive_head = 0xE0
        self.status = 0x50  # DRDY | DSC
        self.dev_ctrl = 0
        self.intrq = False
        self.pio_buf = bytearray()
        self.pio_pos = 0
        self.pio_write = False
        self.write_lba = 0
        self.write_count = 0
        self.multiple = 16
        self.block_bytes = 512
        self.dma = None  # (is_write, lba, sectors) waiting for the engine

    def _try_dma(self):
        """Run a pending transfer once both the drive and DMA engine are started."""
        ctrl = self.cfg_regs.get(0xC3000400, 0)
        if self.dma is None or not (ctrl & 1):
            return
        is_write, lba, cnt = self.dma
        addr = self.cfg_regs.get(0xC300040C, 0)
        length = self.cfg_regs.get(0xC3000408, 0)
        if self.emu.debug:
            print(f"[DMA] {'write' if is_write else 'read'} lba=0x{lba:X} cnt={cnt} "
                  f"addr=0x{addr:08X} lenreg=0x{length:X}")
        ram = self.emu.ram_pointer(addr, cnt * 512)
        self.dma = None
        if ram is None:
            print("[DMA] Address is outside RAM")
            self.status, self.error = 0x51, 0x04
        else:
            for i in range(cnt):
                if is_write:
                    self.disk.write_sector(lba + i, ctypes.string_at(ram + i * 512, 512))
                else:
                    ctypes.memmove(ram + i * 512, self.disk.read_sector(lba + i), 512)
            self.status = 0x50
            if not is_write:
                self.emu.flush_code_cache()
        self._raise_irq()

    def _raise_irq(self):
        if (self.dev_ctrl & 0x02) == 0:  # nIEN == 0
            self.intrq = True
            self.emu.raise_irq(0, IRQ_IDE)

    def _clear_irq(self):
        self.intrq = False
        self.emu.clear_irq(0, IRQ_IDE)

    def _get_lba(self):
        if self.drive_head & 0x40:
            return (
                ((self.drive_head & 0x0F) << 24)
                | (self.lba_high << 16)
                | (self.lba_mid << 8)
                | self.lba_low
            )
        cyl = (self.lba_high << 8) | self.lba_mid
        return (cyl * 16 + (self.drive_head & 0x0F)) * 63 + max(self.lba_low, 1) - 1

    def _record_mmio(self, rw, addr, val, pc):
        if not self.emu.debug:
            return
        entry = f"{rw}@0x{pc:X}:+0x{addr - 0xC3000000:X}=0x{val:X}"
        if len(self.first_mmio) < 40:
            self.first_mmio.append(entry)
        self.last_mmio.append(entry)
        self.mmio_pcs[pc] += 1

    def _build_identify(self):
        buf = bytearray(512)

        def put_w(idx, val):
            struct.pack_into("<H", buf, idx * 2, val & 0xFFFF)

        def put_str(start_word, word_count, text):
            raw = text.encode("ascii", "replace")[: word_count * 2].ljust(word_count * 2, b" ")
            for i in range(word_count):
                buf[(start_word + i) * 2] = raw[i * 2 + 1]
                buf[(start_word + i) * 2 + 1] = raw[i * 2]

        total = self.disk.total_sectors
        put_w(0, 0x045A)
        put_w(1, min(16383, total // (16 * 63)))
        put_w(3, 16)
        put_w(6, 63)
        put_str(10, 10, "IPOD4G000001")
        put_str(23, 4, "1.00")
        put_str(27, 20, "TOSHIBA MK2004GAL")
        put_w(47, 0x8010)  # Max 16 sectors per block
        put_w(49, 0x0200)  # LBA, no DMA (only PIO is emulated)
        put_w(51, 0x0200)
        put_w(53, 0x0003)
        put_w(57, total & 0xFFFF)
        put_w(58, (total >> 16) & 0xFFFF)
        put_w(59, 0x0110)
        put_w(60, total & 0xFFFF)
        put_w(61, (total >> 16) & 0xFFFF)
        put_w(64, 0x0003)  # PIO 3..4
        for w in (65, 66, 67, 68):
            put_w(w, 120)
        put_w(80, 0x007E)  # ATA-6
        put_w(82, 0x4200)
        put_w(83, 0x4000)
        return buf

    def _start_data_in(self, data, block_bytes):
        self.pio_buf = data
        self.pio_pos = 0
        self.block_bytes = block_bytes
        self.status = 0x58  # DRDY | DSC | DRQ
        self._raise_irq()

    def _exec_cmd(self, cmd, pc):
        self.cmd_count += 1
        lba = self._get_lba()
        cnt = 256 if self.sector_count == 0 else self.sector_count
        self.cmd_log.append(
            f"cmd=0x{cmd:02X} lba=0x{lba:X} cnt={cnt} feat=0x{self.feature:02X} @0x{pc:X}"
        )
        self._clear_irq()
        self.error = 0
        self.pio_write = False
        self.dma = None

        if cmd in (0xC8, 0xCA):  # READ DMA / WRITE DMA
            self.dma = (cmd == 0xCA, lba, cnt)
            self.status = 0x58
            self._try_dma()
        elif cmd == 0xEC:  # IDENTIFY DEVICE
            self._start_data_in(self._build_identify(), 512)
        elif cmd in (0x20, 0x21, 0xC4):  # READ SECTORS / READ MULTIPLE
            data = bytearray()
            for i in range(cnt):
                data.extend(self.disk.read_sector(lba + i))
            self._start_data_in(data, 512 * (self.multiple if cmd == 0xC4 else 1))
        elif cmd in (0x30, 0x31, 0xC5):  # WRITE SECTORS / WRITE MULTIPLE
            self.pio_buf = bytearray()
            self.pio_pos = 0
            self.pio_write = True
            self.write_lba = lba
            self.write_count = cnt
            self.block_bytes = 512 * (self.multiple if cmd == 0xC5 else 1)
            self.status = 0x58  # No IRQ before the first write block
        elif cmd == 0xC6:  # SET MULTIPLE MODE
            self.multiple = self.sector_count or 16
            self.status = 0x50
            self._raise_irq()
        elif cmd in (0xEF, 0x91, 0xE7, 0xEA, 0xE0, 0xE1, 0xE3, 0x00, 0x10):
            self.status = 0x50
            self._raise_irq()
        else:
            print(f"[ATA] Unsupported command 0x{cmd:02X}")
            self.status = 0x51  # ERR
            self.error = 0x04   # ABRT
            self._raise_irq()

    def read(self, addr, size, pc):
        if 0xC30001E0 <= addr <= 0xC30001FC:
            reg = (addr - 0xC30001E0) >> 2
            if reg == 0:  # Data
                val = 0
                if not self.pio_write and self.pio_pos < len(self.pio_buf):
                    n = min(size, len(self.pio_buf) - self.pio_pos)
                    val = int.from_bytes(self.pio_buf[self.pio_pos : self.pio_pos + n], "little")
                    self.pio_pos += n
                    if self.pio_pos >= len(self.pio_buf):
                        self.status = 0x50
                    elif self.pio_pos % self.block_bytes == 0:
                        self._raise_irq()  # Next block is ready
            elif reg == 7:
                val = self.status
                self._clear_irq()
            else:
                val = (None, self.error, self.sector_count, self.lba_low,
                       self.lba_mid, self.lba_high, self.drive_head)[reg]
        elif addr == 0xC30003F8:  # Alternate status: does not acknowledge
            val = self.status
        elif addr == IDE_CFG_ADDR:
            val = self.cfg_regs.get(addr, 0) & ~IDE_CFG_INTRQ
            if self.intrq:
                val |= IDE_CFG_INTRQ
        else:
            val = self.cfg_regs.get(addr, 0)

        self._record_mmio("R", addr, val, pc)
        return val

    def write(self, addr, size, value, pc):
        self._record_mmio("W", addr, value, pc)
        if 0xC30001E0 <= addr <= 0xC30001FC:
            reg = (addr - 0xC30001E0) >> 2
            if reg == 0:
                if self.pio_write:
                    self.pio_buf.extend((value & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))
                    if len(self.pio_buf) >= self.write_count * 512:
                        for i in range(self.write_count):
                            sec = self.pio_buf[i * 512 : (i + 1) * 512]
                            self.disk.write_sector(self.write_lba + i, sec)
                        self.pio_write = False
                        self.status = 0x50
                        self._raise_irq()
                    elif len(self.pio_buf) % self.block_bytes == 0:
                        self._raise_irq()
            elif reg == 1:
                self.feature = value & 0xFF
            elif reg == 2:
                self.sector_count = value & 0xFF
            elif reg == 3:
                self.lba_low = value & 0xFF
            elif reg == 4:
                self.lba_mid = value & 0xFF
            elif reg == 5:
                self.lba_high = value & 0xFF
            elif reg == 6:
                self.drive_head = value & 0xFF
            elif reg == 7:
                self._exec_cmd(value & 0xFF, pc)
        elif addr == 0xC30003F8:
            self.dev_ctrl = value & 0xFF
            if value & 0x04:  # SRST
                self.error = 0x01
                self.sector_count = 1
                self.lba_low = 1
                self.lba_mid = 0
                self.lba_high = 0
                self.status = 0x50
                self._clear_irq()
        else:
            if addr == IDE_CFG_ADDR and (value & 0x80000000):
                self._clear_irq()
            self.cfg_regs[addr] = value
            if addr == 0xC3000400:
                self._try_dma()


# ---------------------------------------------------------------------------
# PP5020 I2C (PCF50605 PMU + Wolfson codec)
# ---------------------------------------------------------------------------
class PP5020I2C:
    def __init__(self, emu):
        self.emu = emu
        self.tx_count = 0
        self.reset()

    def reset(self):
        self.ctrl = 0
        self.addr = 0
        self.data = [0, 0, 0, 0]
        # 0x30/0x31: ADC result (healthy battery) and its "ready" bit
        self.pmu_regs = {0x00: 0x01, 0x08: 0x80, 0x20: 0x1F, 0x22: 0x1F,
                         0x30: 0xD0, 0x31: 0x80}
        self.reg_ptr = {}
        self.seen = collections.Counter()

    def _transfer(self):
        """One transaction: DATA0..3 hold one byte each, CTRL bits 1-2 = length - 1."""
        is_read = bool(self.addr & 1)
        dev = (self.addr >> 1) & 0x7F
        length = ((self.ctrl >> 1) & 3) + 1
        if is_read:
            reg = self.reg_ptr.get(dev, 0)
            for i in range(length):
                self.data[i] = self.pmu_regs.get(reg + i, 0) if dev == 0x08 else 0
            self.reg_ptr[dev] = reg + length
            values = self.data[:length]
        else:
            reg = self.data[0] & 0xFF
            values = [v & 0xFF for v in self.data[1:length]]
            if dev == 0x08:
                for i, v in enumerate(values):
                    self.pmu_regs[reg + i] = v
            self.reg_ptr[dev] = reg + len(values)

        if not self.emu.debug:
            return
        key = (dev, "read" if is_read else "write", reg)
        self.seen[key] += 1
        text = f"dev=0x{dev:02X} {key[1]} reg=0x{reg:02X}"
        if self.seen[key] == 1:
            print(f"[I2C] {text} len={length} data={[hex(v) for v in values]}")
        elif self.seen[key] % 5000 == 0:
            print(f"[I2C] {text} repeated {self.seen[key]} times")

    def read(self, addr, size):
        off = addr - 0x7000C000
        if off == 0x00:
            return self.ctrl & ~0x80
        if off == 0x04:
            return self.addr
        if off in (0x0C, 0x10, 0x14, 0x18):
            return self.data[(off - 0x0C) >> 2]
        if off == 0x1C:
            self.emu.clear_irq(1, HI_IRQ_I2C)  # Reading status acknowledges
        return 0

    def write(self, addr, size, value):
        off = addr - 0x7000C000
        if off == 0x00:
            self.ctrl = value
            if value & 0x80:  # Start transfer
                self.tx_count += 1
                self._transfer()
                self.ctrl &= ~0x80
                self.emu.raise_irq(1, HI_IRQ_I2C)
        elif off == 0x04:
            self.addr = value
        elif off in (0x0C, 0x10, 0x14, 0x18):
            self.data[(off - 0x0C) >> 2] = value


# ---------------------------------------------------------------------------
# GPIO: buttons on port A (active low), scroll wheel on port B bits 4-5
# ---------------------------------------------------------------------------
class PP5020GPIO:
    BASE = 0x6000D000
    HI_IRQ_GPIO0 = 1 << 0
    INPUT, INT_STAT, INT_EN, INT_LEV, INT_CLR = 0x30, 0x40, 0x50, 0x60, 0x70
    GRAY = (0, 1, 3, 2)

    def __init__(self, emu):
        self.emu = emu
        self.reset()

    def reset(self):
        self.regs = collections.defaultdict(int)
        self.phase = 0
        self.pending = 0  # Wheel steps still to be played out
        self.last_step = 0
        self.last_inputs = None

    def input_value(self, port):
        e = self.emu
        if port == 0:
            val = 0x3F
            for pressed, bit in (
                (e.btn_select, 0x01), (e.btn_menu, 0x02), (e.btn_play or e.usec_timer < e.power_off_until, 0x04),
                (e.btn_prev, 0x08), (e.btn_next, 0x10), (e.hold_switch, 0x20),
            ):
                if pressed:
                    val &= ~bit
            return val
        if port == 1:
            return self.GRAY[self.phase] << 4
        return 0

    def scroll(self, steps):
        self.pending = max(-24, min(24, self.pending + steps))

    def poll(self):
        # One quadrature step at a time, spaced so the firmware sees each one
        if self.pending and self.emu.usec_timer - self.last_step >= 5000:
            step = 1 if self.pending > 0 else -1
            self.phase = (self.phase + step) % 4
            self.pending -= step
            self.last_step = self.emu.usec_timer
        inputs = (self.input_value(0), self.input_value(1))
        if inputs != self.last_inputs:
            self.last_inputs = inputs
            if self.emu.debug:
                self.emu.input_log.write(f"INPUT portA=0x{inputs[0]:02X} portB=0x{inputs[1]:02X} "
                                     f"t={self.emu.usec_timer}\n")
        self._update_irq()

    def _update_irq(self):
        active = False
        for port in range(4):
            off = port * 4
            enabled = self.regs[self.INT_EN + off] & 0xFF
            matches = ~(self.input_value(port) ^ self.regs[self.INT_LEV + off])
            self.regs[self.INT_STAT + off] |= matches & enabled
            active = active or bool(self.regs[self.INT_STAT + off] & enabled)
        if active:
            self.emu.raise_irq(1, self.HI_IRQ_GPIO0)
        else:
            self.emu.clear_irq(1, self.HI_IRQ_GPIO0)

    def read(self, addr):
        off = (addr - self.BASE) & 0x7FF
        if self.INPUT <= off < self.INPUT + 16:
            return self.input_value((off - self.INPUT) >> 2)
        return self.regs[off]

    def write(self, addr, value):
        raw = addr - self.BASE
        off = raw & 0x7FF
        if raw & 0x800:  # Bitwise alias: high byte = mask, low byte = new bits
            mask, bits = (value >> 8) & 0xFF, value & 0xFF
        else:
            mask, bits = 0xFFFFFFFF, value
        if self.INT_CLR <= off < self.INT_CLR + 16:
            self.regs[off - self.INT_CLR + self.INT_STAT] &= ~(mask & bits)
        else:
            self.regs[off] = (self.regs[off] & ~mask) | (bits & mask)
        self._update_irq()


# ---------------------------------------------------------------------------
# PP5020 LCD1 (HD66753 160x128 4-shade grayscale)
# ---------------------------------------------------------------------------
class PP5020LCD:
    def __init__(self, debug=False):
        # Raw record of every command/data write (only with --debug)
        self.trace = open("lcd_trace.txt", "w", buffering=1) if debug else None
        self.reset()

    def reset(self):
        self.ctrl = 0
        self.cmd_count = 0
        self.px_count = 0
        self.vram = bytearray(LCD_W * LCD_H)
        self.cur_reg = 0
        self.regs = {}
        self.gram_addr = 0
        self.byte_buf = {}
        self.dirty = True

    def read(self, addr):
        off = addr - 0x70003000
        if off == 0x00:
            return self.ctrl & ~0x80008000  # Never busy
        if off == 0x08:
            return self.cur_reg
        return 0

    def _apply_cmd(self, cmd16):
        self.cur_reg = cmd16 & 0xFFFF
        self.cmd_count += 1

    def _apply_data(self, data16):
        r = self.cur_reg
        self.regs[r] = data16
        if r == 0x11:  # RAM address: bits 0-4 = 8-pixel column, bits 5+ = line
            self.gram_addr = data16
        elif r == 0x12:  # Write 8 pixels (2bpp)
            # The firmware fills vertical strips, and the panel's columns are
            # mirrored: column 20 is the left edge, column 1 the right edge.
            col = 20 - (self.gram_addr & 0x1F)
            y = self.gram_addr >> 5
            if 0 <= col < LCD_W // 8 and y < LCD_H:
                start = y * LCD_W + col * 8
                for i in range(8):
                    self.vram[start + i] = (data16 >> (14 - 2 * i)) & 0x03
                self.px_count += 8
                self.dirty = True
            self.gram_addr += 32  # Next line down

    def write(self, addr, size, value):
        off = addr - 0x70003000
        if off == 0x00:
            self.ctrl = value
            return
        if off not in (0x08, 0x10):
            return
        if self.trace:
            self.trace.write(f"{off:X} {size} {value:X}\n")

        # Packed 32-bit bridge commands
        if size == 4 and (value & 0x00FF0000) in (0x00740000, 0x00760000):
            if value & 0x00FF0000 == 0x00740000:
                self._apply_cmd(value & 0xFFFF)
            else:
                self._apply_data(value & 0xFFFF)
            return

        apply = self._apply_cmd if off == 0x08 else self._apply_data
        if value > 0xFF:  # Whole 16-bit word
            self.byte_buf.pop(off, None)
            apply(value & 0xFFFF)
        elif off in self.byte_buf:  # 8-bit bus: low byte completes the word
            apply((self.byte_buf.pop(off) << 8) | value)
        else:  # High byte
            self.byte_buf[off] = value


# ---------------------------------------------------------------------------
# IPSW Firmware Loader
# ---------------------------------------------------------------------------
def load_firmware_from_ipsw(ipsw_path):
    with zipfile.ZipFile(ipsw_path, "r") as zf:
        fw_name = None
        for name in zf.namelist():
            base = os.path.basename(name)
            if base.startswith("Firmware-"):
                fw_name = name
            elif base == "manifest.plist":
                manifest = zf.read(name).decode("utf-8", "replace")
                for key in ("BuildID", "FamilyID", "UpdaterFamilyID", "DefaultColor"):
                    idx = manifest.find(f"<key>{key}</key>")
                    if idx != -1:
                        line = manifest[idx:].splitlines()
                        if len(line) > 1:
                            print(f"[IPSW] manifest {key}: {line[1].strip()}")
        if fw_name is None:
            raise FileNotFoundError("No Firmware-* image found in IPSW")
        fw = zf.read(fw_name)
        print(f"[IPSW] Loaded {os.path.basename(fw_name)} ({len(fw)} bytes)")

    # Apple image directory at 0x4200 (40-byte entries)
    osos_payload = None
    for idx in range(16):
        off = 0x4200 + idx * 40
        if off + 40 > len(fw):
            break
        fields = struct.unpack_from("<10I", fw, off)
        type_str = struct.pack("<I", fields[0]).decode("ascii", "replace")
        id_str = struct.pack("<I", fields[1]).decode("ascii", "replace")
        if type_str not in ("!ATA", "ATA!") or fields[4] == 0:
            continue
        dev_off, length, addr, entry = fields[3:7]
        vers, load_addr = fields[8], fields[9]
        print(
            f"[IPSW] dir[{idx}] type='{type_str}' id='{id_str}' "
            f"devOff=0x{dev_off:X} len=0x{length:X} addr=0x{addr:X} "
            f"entry=0x{entry:X} vers=0x{vers:X} loadAddr=0x{load_addr:X}"
        )
        if id_str == "soso" and osos_payload is None:
            payload_off = dev_off + 0x200
            osos_payload = fw[payload_off : payload_off + length]
            print(f"[IPSW] Extracted osos payload: {len(osos_payload)} bytes from 0x{payload_off:X}")

    if osos_payload is None:
        raise RuntimeError("Could not find 'soso' (osos) firmware entry in IPSW")

    vecs = struct.unpack_from("<4I", osos_payload, 0)
    print("[IPSW] Vectors[0..3]: " + " ".join(f"0x{v:08X}" for v in vecs))
    return osos_payload


# ---------------------------------------------------------------------------
# PP5020 Dual-Core Emulator
# ---------------------------------------------------------------------------
class IPod4GEmulator:
    def __init__(self, firmware_bytes, disk_path=None, verbose=False, verbose_all=False,
                 no_irq=False, no_cop=False, debug=False):
        self.debug = debug
        self.firmware = firmware_bytes
        self.verbose = verbose
        self.verbose_all = verbose_all
        self.no_irq = no_irq
        self.no_cop = no_cop

        self.sdram_buf = ctypes.create_string_buffer(SDRAM_SIZE)
        self.flash_buf = ctypes.create_string_buffer(FLASH_SIZE)
        self.iram_buf = ctypes.create_string_buffer(IRAM_SIZE)
        ctypes.memmove(self.sdram_buf, self.firmware, min(len(self.firmware), SDRAM_SIZE))

        # Which input-related registers the firmware touches
        self.input_log = open("input_log.txt", "w", buffering=1) if debug else None
        self._input_seen = collections.Counter()
        self.mmio_store = {}
        self._verbose_counts = collections.Counter()

        self._reset_soc_state()

        # Input state
        self.btn_menu = False
        self.btn_play = False
        self.btn_prev = False
        self.btn_next = False
        self.btn_select = False
        self.hold_switch = False
        self.power_off_until = 0
        self.wheel_pos = 0
        self.wheel_touched = False
        self.wheel_touch_until = 0

        # Peripherals
        self.disk = VirtualATADisk(disk_path=disk_path)
        self.ata = PP5020ATA(self, self.disk)
        self.i2c = PP5020I2C(self)
        self.gpio = PP5020GPIO(self)
        self.lcd = PP5020LCD(debug)

        self.cpu_insns = 0
        self.cop_insns = 0
        self.irq_count = 0
        self.idle_wakes = 0

        # Diagnostics
        self.cpu_mmio_hist = collections.deque(maxlen=20)
        self.cop_mmio_hist = collections.deque(maxlen=20)
        self.irq_mmio_pcs = collections.Counter()
        self.trace_left = 0
        self.trace_from_pc = None
        self._cpu_code_hook = None
        self._burst = 0

        self.cpu = self._create_core(0)
        self.cop = self._create_core(1)
        self._setup_hooks()

    def _reset_soc_state(self):
        self.int_raw = [0, 0]
        self.int_forced = [0, 0]
        self.cpu_irq_en = [0, 0]
        self.cop_irq_en = [0, 0]
        self.cpu_fiq_en = [0, 0]
        self.cop_fiq_en = [0, 0]
        self.timer_cfg = [0, 0]
        self.timer_val = [0, 0]
        self.usec_timer = 0
        self.cpu_sleeping = False
        self.cop_sleeping = False
        self._cpu_slept_pc = None
        self._cop_slept_pc = None

    def _create_core(self, core_id):
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        for base in SDRAM_ALIASES:
            uc.mem_map_ptr(base, SDRAM_SIZE, 7, ctypes.addressof(self.sdram_buf))
        uc.mem_map_ptr(0x20000000, FLASH_SIZE, 7, ctypes.addressof(self.flash_buf))
        uc.mem_map_ptr(0x40000000, IRAM_SIZE, 7, ctypes.addressof(self.iram_buf))

        def make_mmio_r(base_addr):
            def cb(_uc, offset, size, _ud):
                return self._mmio_read(core_id, base_addr + offset, size)
            return cb

        def make_mmio_w(base_addr):
            def cb(_uc, offset, size, value, _ud):
                self._mmio_write(core_id, base_addr + offset, size, value)
            return cb

        for base_addr, sz in (
            (0x60000000, 128 * 1024),
            (0x70000000, 128 * 1024),
            (0xC3000000, 64 * 1024),
            (0xC5000000, 64 * 1024),
            (0xC6000000, 64 * 1024),
            (0xF0000000, 64 * 1024),
        ):
            uc.mmio_map(base_addr, sz, make_mmio_r(base_addr), None, make_mmio_w(base_addr), None)

        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.reg_write(UC_ARM_REG_PC, 0x00000000)
        return uc

    def _setup_hooks(self):
        def on_ctl_write(uc, access, address, size, value, core_id):
            if address == 0x60007000 and core_id == 0 and (value & 0x80000000):
                if self._pending_irq(0) or self._pending_fiq(0):
                    return
                self.cpu_sleeping = True
                self._cpu_slept_pc = (uc.reg_read(UC_ARM_REG_PC) + 4) & 0xFFFFFFFF
                uc.emu_stop()
            elif address == 0x60007004 and core_id == 1 and (value & 0x80000000):
                if self._pending_irq(1) or self._pending_fiq(1):
                    return
                self.cop_sleeping = True
                self._cop_slept_pc = (uc.reg_read(UC_ARM_REG_PC) + 4) & 0xFFFFFFFF
                uc.emu_stop()

        self.cpu.hook_add(UC_HOOK_MEM_WRITE, on_ctl_write, 0, 0x60007000, 0x60007007)
        self.cop.hook_add(UC_HOOK_MEM_WRITE, on_ctl_write, 1, 0x60007000, 0x60007007)

    def _log_input(self, rw, addr, value, pc):
        wheel = 0x7000C100 <= addr < 0x7000C200
        gpio = 0x6000D000 <= addr < 0x6000E000
        irq_setup = rw == "W" and 0x60004000 <= addr < 0x60004140 and (addr & 0xFF) >= 0x20
        if wheel or gpio or irq_setup:
            key = (rw, addr, pc, value)
            self._input_seen[key] += 1
            # Each distinct access once, capped so the file stays small
            if self._input_seen[key] == 1 and len(self._input_seen) <= 4000:
                self.input_log.write(f"{rw} 0x{addr:08X} = 0x{value:X} pc=0x{pc:X} t={self.usec_timer}\n")

    def _log_verbose(self, tag, core_id, addr, pc, msg):
        if not self.verbose:
            return
        if not self.verbose_all:
            key = (tag, core_id, addr & 0xFFFFF000, pc)
            self._verbose_counts[key] += 1
            if self._verbose_counts[key] > 3:
                return
        cname = "CPU" if core_id == 0 else "COP"
        print(f"[{tag}:{cname}] @0x{pc:08X} 0x{addr:08X}: {msg}")

    def ram_pointer(self, addr, size):
        """Host pointer for a guest RAM range, or None if it is not all RAM."""
        regions = [(base, self.sdram_buf, SDRAM_SIZE) for base in SDRAM_ALIASES]
        regions.append((0x40000000, self.iram_buf, IRAM_SIZE))
        for base, buf, length in regions:
            if base <= addr and addr + size <= base + length:
                return ctypes.addressof(buf) + addr - base
        return None

    def flush_code_cache(self):
        self._flush_tb(self.cpu)
        self._flush_tb(self.cop)

    def raise_irq(self, bank, mask):
        self.int_raw[bank] |= mask
        if mask & (self.cpu_irq_en[bank] | self.cpu_fiq_en[bank]):
            self.cpu_sleeping = False
        if mask & (self.cop_irq_en[bank] | self.cop_fiq_en[bank]):
            self.cop_sleeping = False

    def clear_irq(self, bank, mask):
        self.int_raw[bank] &= ~mask

    def _bank_eff_raw(self, bank):
        return self.int_raw[bank] | self.int_forced[bank]

    def _irq_stat(self, core_id, bank):
        en = self.cpu_irq_en if core_id == 0 else self.cop_irq_en
        raw = self._bank_eff_raw(bank)
        if bank == 0 and (self._bank_eff_raw(1) & en[1]):
            raw |= IRQ_HI_INT
        return raw & en[bank]

    def _pending_irq(self, core_id):
        if self.no_irq:
            return False
        en = self.cpu_irq_en if core_id == 0 else self.cop_irq_en
        return self._irq_stat(core_id, 0) != 0 or (self._bank_eff_raw(1) & en[1]) != 0

    def _pending_fiq(self, core_id):
        if self.no_irq:
            return False
        en = self.cpu_fiq_en if core_id == 0 else self.cop_fiq_en
        return any(self._bank_eff_raw(b) & en[b] for b in (0, 1))

    def _deliver_exception(self, uc, is_fiq):
        old_cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        old_pc = uc.reg_read(UC_ARM_REG_PC)
        target_mode = 0x11 if is_fiq else 0x12
        new_cpsr = (old_cpsr & ~0x3F) | target_mode | 0x80 | (0x40 if is_fiq else 0)
        uc.reg_write(UC_ARM_REG_CPSR, new_cpsr)
        uc.reg_write(UC_ARM_REG_SPSR, old_cpsr)
        uc.reg_write(UC_ARM_REG_LR, (old_pc + 4) & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, 0x0000001C if is_fiq else 0x00000018)
        self.irq_count += 1

    def _check_and_deliver_irqs(self, uc, core_id):
        cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        if not (cpsr & 0x40) and self._pending_fiq(core_id):
            is_fiq = True
        elif not (cpsr & 0x80) and self._pending_irq(core_id):
            is_fiq = False
        else:
            return False
        if core_id == 0 and self.cpu_sleeping:
            self.cpu_sleeping = False
            self.idle_wakes += 1
        elif core_id == 1 and self.cop_sleeping:
            self.cop_sleeping = False
            self.idle_wakes += 1
        self._deliver_exception(uc, is_fiq)
        return True

    def _mmio_read(self, core_id, addr, size):
        uc = self.cpu if core_id == 0 else self.cop
        pc = cpsr = 0
        if self.debug or self.verbose:
            pc = uc.reg_read(UC_ARM_REG_PC)
            cpsr = uc.reg_read(UC_ARM_REG_CPSR)

        if addr == 0x60000000:  # PROC_ID
            val = 0x55 if core_id == 0 else 0xAA
        elif 0x60004000 <= addr < 0x60004200:  # Interrupt controller
            bank = 1 if addr >= 0x60004100 else 0
            off = addr & 0xFF
            if off == 0x00:
                val = self._irq_stat(0, bank)
            elif off == 0x04:
                val = self._irq_stat(1, bank)
            elif off == 0x08:
                val = self._bank_eff_raw(bank) & self.cpu_fiq_en[bank]
            elif off == 0x0C:
                val = self._bank_eff_raw(bank) & self.cop_fiq_en[bank]
            elif off == 0x10:
                val = self._bank_eff_raw(bank)
            elif off == 0x14:
                val = self.int_forced[bank]
            elif off in (0x20, 0x24):
                val = self.cpu_irq_en[bank]
            elif off in (0x30, 0x34):
                val = self.cop_irq_en[bank]
            else:
                val = self.mmio_store.get(addr, 0)
        elif addr == 0x60005000:
            val = self.timer_cfg[0]
        elif addr == 0x60005004:
            self.clear_irq(0, IRQ_TIMER1)
            val = self.timer_val[0]
        elif addr == 0x60005008:
            val = self.timer_cfg[1]
        elif addr == 0x6000500C:
            self.clear_irq(0, IRQ_TIMER2)
            val = self.timer_val[1]
        elif addr == 0x60005010:
            val = self.usec_timer
        elif 0x6000D000 <= addr < 0x6000E000:
            val = self.gpio.read(addr)
        elif addr == 0x60007000:
            val = 0x80000000 if self.cpu_sleeping else 0
        elif addr == 0x60007004:
            val = 0x80000000 if self.cop_sleeping else 0
        elif addr == 0x70000000:  # CHIP_ID
            val = 0x50200002
        elif addr == 0x7000003C:
            val = self.mmio_store.get(addr, 0) | 0x40000000  # PLL locked
        elif 0x70003000 <= addr < 0x70003040:
            val = self.lcd.read(addr)
        elif 0x7000C000 <= addr < 0x7000C040:
            val = self.i2c.read(addr, size)
        elif 0xC3000000 <= addr < 0xC3010000:
            val = self.ata.read(addr, size, pc)
        elif addr == 0xC60000EC:
            val = self.mmio_store.get(addr, 0) | 0x80000000
        else:
            val = self.mmio_store.get(addr, 0)

        if self.debug or self.verbose:
            hist = self.cpu_mmio_hist if core_id == 0 else self.cop_mmio_hist
            hist.append(f"R@0x{pc:X}:0x{addr:X}=0x{val:X}")
            if core_id == 0 and (cpsr & 0x1F) in (0x11, 0x12):
                self.irq_mmio_pcs[pc] += 1
            if self.debug:
                self._log_input("R", addr, val, pc)
            self._log_verbose("MMIO-R", core_id, addr, pc, f"-> 0x{val:X}")
        return val

    def _mmio_write(self, core_id, addr, size, value):
        uc = self.cpu if core_id == 0 else self.cop
        pc = cpsr = 0
        if self.debug or self.verbose:
            pc = uc.reg_read(UC_ARM_REG_PC)
            cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        if self.debug or self.verbose:
            hist = self.cpu_mmio_hist if core_id == 0 else self.cop_mmio_hist
            hist.append(f"W@0x{pc:X}:0x{addr:X}=0x{value:X}")
            if core_id == 0 and (cpsr & 0x1F) in (0x11, 0x12):
                self.irq_mmio_pcs[pc] += 1
            if self.debug:
                self._log_input("W", addr, value, pc)
            self._log_verbose("MMIO-W", core_id, addr, pc, f"<- 0x{value:X}")

        if 0x60004000 <= addr < 0x60004200:
            bank = 1 if addr >= 0x60004100 else 0
            off = addr & 0xFF
            if off == 0x18:
                self.int_forced[bank] |= value
            elif off == 0x1C:
                self.int_forced[bank] &= ~value
            elif off in (0x20, 0x24):
                self.cpu_irq_en[bank] |= value
            elif off == 0x28:
                self.cpu_irq_en[bank] &= ~value
            elif off in (0x30, 0x34):
                self.cop_irq_en[bank] |= value
            elif off == 0x38:
                self.cop_irq_en[bank] &= ~value
            else:
                self.mmio_store[addr] = value
        elif addr == 0x60005000:
            self.timer_cfg[0] = value
            if value & 0x80000000:
                self.timer_val[0] = (value & 0x1FFFFFFF) or 1000
        elif addr == 0x60005008:
            self.timer_cfg[1] = value
            if value & 0x80000000:
                self.timer_val[1] = (value & 0x1FFFFFFF) or 1000
        elif addr == 0x60007000:
            if not (value & 0x80000000):
                self.cpu_sleeping = False
        elif addr == 0x60007004:
            if not (value & 0x80000000):
                self.cop_sleeping = False
        elif addr == 0x7000003C:
            self.mmio_store[addr] = value | (0x40000000 if (value & 0x00400000) else 0)
        elif 0x70003000 <= addr < 0x70003040:
            self.lcd.write(addr, size, value)
        elif 0x7000C000 <= addr < 0x7000C040:
            self.i2c.write(addr, size, value)
        elif 0x6000D000 <= addr < 0x6000E000:
            self.gpio.write(addr, value)
        elif 0xC3000000 <= addr < 0xC3010000:
            self.ata.write(addr, size, value, pc)
        else:
            self.mmio_store[addr] = value

    def _update_cpu_code_hook(self):
        need_watch = self.trace_left > 0 or self.trace_from_pc is not None
        if need_watch and self._cpu_code_hook is None:
            def code_cb(uc, address, size, _ud):
                cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                self.cpu_insns += 1
                if self.trace_from_pc is not None and address == self.trace_from_pc:
                    self.trace_left = max(self.trace_left, 60)
                    self.trace_from_pc = None
                if self.trace_left > 0:
                    try:
                        insn = struct.unpack("<I", uc.mem_read(address, 4))[0]
                        asm = disasm_arm32(insn, address)
                    except UcError:
                        insn, asm = 0, "?"
                    sp = uc.reg_read(UC_ARM_REG_SP)
                    lr = uc.reg_read(UC_ARM_REG_LR)
                    print(f"[TRACE:CPU] 0x{address:08X}: 0x{insn:08X}  {asm:<32s} "
                          f"CPSR=0x{cpsr:08X} SP=0x{sp:08X} LR=0x{lr:08X}")
                    self.trace_left -= 1

            self._cpu_code_hook = self.cpu.hook_add(UC_HOOK_CODE, code_cb)
            self._flush_tb(self.cpu)
        elif not need_watch and self._cpu_code_hook is not None:
            self.cpu.hook_del(self._cpu_code_hook)
            self._cpu_code_hook = None
            self._flush_tb(self.cpu)

    @staticmethod
    def _flush_tb(uc):
        flush = getattr(uc, "ctl_flush_tb", None)
        if flush:
            flush()

    def _advance_timers(self, usecs):
        self.usec_timer = (self.usec_timer + usecs) & 0xFFFFFFFF
        for idx, irq_bit in ((0, IRQ_TIMER1), (1, IRQ_TIMER2)):
            cfg = self.timer_cfg[idx]
            if cfg & 0x80000000:
                period = (cfg & 0x1FFFFFFF) or 1000
                self.timer_val[idx] -= usecs
                if self.timer_val[idx] <= 0:
                    self.raise_irq(0, irq_bit)
                    if cfg & 0x40000000:
                        self.timer_val[idx] = period
                    else:
                        self.timer_val[idx] = 0
                        self.timer_cfg[idx] &= ~0x80000000

    def _run_cpu(self, budget):
        """Run one CPU slice. While an interrupt is waiting for the firmware to
        unmask it, run in short bursts and check between them."""
        while budget > 0 and not self.cpu_sleeping and self._cpu_slept_pc is None:
            chunk = budget
            if self._pending_irq(0) or self._pending_fiq(0):
                if not self._check_and_deliver_irqs(self.cpu, 0):
                    # Vary the length so we don't keep landing in the same spot of a loop
                    self._burst = (self._burst + 37) % 101
                    chunk = min(budget, 60 + self._burst)
            watched = self._cpu_code_hook is not None
            self.cpu.emu_start(self.cpu.reg_read(UC_ARM_REG_PC), 0xFFFFFFFE, count=chunk)
            if not watched:
                self.cpu_insns += chunk
            budget -= chunk

    def step_slice(self, cpu_insns=5000, cop_insns=2000, usecs=250):
        self._advance_timers(usecs)
        self.gpio.poll()

        self._check_and_deliver_irqs(self.cpu, 0)
        if not self.cpu_sleeping:
            self._update_cpu_code_hook()
            try:
                self._run_cpu(cpu_insns)
            except UcError as e:
                pc_err = self.cpu.reg_read(UC_ARM_REG_PC)
                print(f"[ERR:CPU] {e} at PC=0x{pc_err:08X}")
                self.dump_state("CPU_EXCEPTION")
                raise
            if self._cpu_slept_pc is not None:
                self.cpu.reg_write(UC_ARM_REG_PC, self._cpu_slept_pc)
                self._cpu_slept_pc = None

        if not self.no_cop:
            self._check_and_deliver_irqs(self.cop, 1)
            if not self.cop_sleeping:
                pc = self.cop.reg_read(UC_ARM_REG_PC)
                try:
                    self.cop.emu_start(pc, 0xFFFFFFFE, count=cop_insns)
                    self.cop_insns += cop_insns
                except UcError as e:
                    pc_err = self.cop.reg_read(UC_ARM_REG_PC)
                    print(f"[ERR:COP] {e} at PC=0x{pc_err:08X}")
                    self.dump_state("COP_EXCEPTION")
                    raise
                if self._cop_slept_pc is not None:
                    self.cop.reg_write(UC_ARM_REG_PC, self._cop_slept_pc)
                    self._cop_slept_pc = None

    def reset(self):
        ctypes.memset(self.sdram_buf, 0, SDRAM_SIZE)
        ctypes.memmove(self.sdram_buf, self.firmware, min(len(self.firmware), SDRAM_SIZE))
        ctypes.memset(self.iram_buf, 0, IRAM_SIZE)
        self.mmio_store.clear()
        self._reset_soc_state()
        self.wheel_touch_until = 0
        self.power_off_until = 0
        for device in (self.ata, self.i2c, self.gpio, self.lcd):
            device.reset()
        for uc in (self.cpu, self.cop):
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.reg_write(UC_ARM_REG_PC, 0x00000000)
            self._flush_tb(uc)
        print("[EMU] Reset complete.")

    def scroll(self, steps):
        self.gpio.scroll(steps)

    def _disasm_block(self, uc, label, center_pc, before=16, after=48):
        print(f"  DISASM[{label}] @ 0x{center_pc:08X}:")
        for addr in range(max(0, (center_pc - before) & ~3), (center_pc + after) & ~3, 4):
            try:
                insn = struct.unpack("<I", uc.mem_read(addr, 4))[0]
                mark = ">>" if addr == center_pc else "  "
                print(f"  {mark}0x{addr:08X}: 0x{insn:08X}  {disasm_arm32(insn, addr)}")
            except UcError:
                pass

    def dump_state(self, tag="DUMP"):
        regs = [self.cpu.reg_read(r) for r in (
            UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR,
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        cpc, csp, clr, ccpsr, r0, r1, r2, r3 = regs
        kpc = self.cop.reg_read(UC_ARM_REG_PC)
        ksp = self.cop.reg_read(UC_ARM_REG_SP)

        print(f"=== [DIAG:{tag}] ===")
        print(f"  CPU: PC=0x{cpc:08X} SP=0x{csp:08X} LR=0x{clr:08X} CPSR=0x{ccpsr:08X} "
              f"sleep={self.cpu_sleeping} insns={self.cpu_insns:,}")
        print(f"       R0=0x{r0:08X} R1=0x{r1:08X} R2=0x{r2:08X} R3=0x{r3:08X}")
        print(f"  COP: PC=0x{kpc:08X} SP=0x{ksp:08X} sleep={self.cop_sleeping} insns={self.cop_insns:,}")
        print(f"  IRQ: count={self.irq_count} idle_wakes={self.idle_wakes} "
              f"raw=[0x{self.int_raw[0]:08X}, 0x{self.int_raw[1]:08X}] "
              f"cpu_en=[0x{self.cpu_irq_en[0]:08X}, 0x{self.cpu_irq_en[1]:08X}] "
              f"cop_en=[0x{self.cop_irq_en[0]:08X}, 0x{self.cop_irq_en[1]:08X}]")
        print(f"  TMR: T1_cfg=0x{self.timer_cfg[0]:08X} T1_val={self.timer_val[0]} "
              f"T2_cfg=0x{self.timer_cfg[1]:08X} T2_val={self.timer_val[1]} USEC={self.usec_timer}")
        print(f"  IO : LCD_cmds={self.lcd.cmd_count} LCD_px={self.lcd.px_count} "
              f"I2C={self.i2c.tx_count} ATA_cmds={self.ata.cmd_count}")
        if self.ata.cmd_log:
            print("  ATA cmds :", " | ".join(self.ata.cmd_log))
        if self.ata.first_mmio:
            print("  ATA first:", ", ".join(self.ata.first_mmio))
        if self.ata.last_mmio:
            print("  ATA last :", ", ".join(self.ata.last_mmio))
        if self.cpu_mmio_hist:
            print("  MMIO[CPU]:", ", ".join(self.cpu_mmio_hist))
        if self.cop_mmio_hist:
            print("  MMIO[COP]:", ", ".join(self.cop_mmio_hist))

        self._disasm_block(self.cpu, "CPU", cpc, before=12, after=24)
        self._disasm_block(self.cop, "COP", kpc, before=8, after=32)

        shown = set()
        for label, counter in (("HOT_ISR", self.irq_mmio_pcs), ("ATA_MMIO", self.ata.mmio_pcs)):
            for pc, cnt in counter.most_common(3):
                if pc not in shown:
                    shown.add(pc)
                    self._disasm_block(self.cpu, f"{label}({cnt})", pc, before=32, after=64)


# ---------------------------------------------------------------------------
# Pygame GUI (iPod 4G Shell + Click Wheel)
# ---------------------------------------------------------------------------
_SHADES = (
    (175, 190, 175),
    (120, 134, 120),
    (65, 76, 65),
    (20, 26, 20),
)

_KEY_BUTTONS = {
    pygame.K_m: "btn_menu",
    pygame.K_ESCAPE: "btn_menu",
    pygame.K_RETURN: "btn_select",
    pygame.K_SPACE: "btn_play",
    pygame.K_LEFT: "btn_prev",
    pygame.K_RIGHT: "btn_next",
}


class IPodGUI:
    def __init__(self, emu):
        self.emu = emu
        pygame.init()
        self.win_w = 540
        self.win_h = 820
        self.screen = pygame.display.set_mode((self.win_w, self.win_h))
        pygame.display.set_caption("iPod 4G Emulator (PP5020)")
        self.font = pygame.font.SysFont("arial", 16, bold=True)
        self.small_font = pygame.font.SysFont("consolas", 13)
        self.lcd_surf = pygame.Surface((LCD_W, LCD_H))
        self.lcd_rect = pygame.Rect(
            (self.win_w - LCD_W * LCD_SCALE) // 2, 34,
            LCD_W * LCD_SCALE, LCD_H * LCD_SCALE,
        )
        self.wheel_center = (self.win_w // 2, 600)
        self.wheel_outer_r = 145
        self.wheel_inner_r = 52
        self.press = None          # Button under the mouse when it went down
        self.dragging_wheel = False
        self.moved = False
        self.last_angle = None
        self.releases = {}         # button name -> time to release it

    def _update_lcd_surface(self):
        if not self.emu.lcd.dirty:
            return
        px = pygame.PixelArray(self.lcd_surf)
        vram = self.emu.lcd.vram
        for y in range(LCD_H):
            row = y * LCD_W
            for x in range(LCD_W):
                px[x, y] = _SHADES[vram[row + x] & 3]
        del px
        self.emu.lcd.dirty = False

    def render(self, ips):
        self.screen.fill((235, 236, 240))
        pygame.draw.rect(self.screen, (40, 42, 46), self.lcd_rect.inflate(16, 16), border_radius=10)
        self._update_lcd_surface()
        self.screen.blit(pygame.transform.scale(self.lcd_surf, self.lcd_rect.size), self.lcd_rect)

        cx, cy = self.wheel_center
        pygame.draw.circle(self.screen, (205, 207, 212), (cx, cy), self.wheel_outer_r)
        pygame.draw.circle(self.screen, (170, 173, 180), (cx, cy), self.wheel_outer_r, 2)
        pygame.draw.circle(self.screen, (238, 239, 242), (cx, cy), self.wheel_inner_r)
        pygame.draw.circle(self.screen, (180, 182, 188), (cx, cy), self.wheel_inner_r, 2)

        for text, pos in (
            ("MENU", (cx, cy - 108)),
            (">||", (cx, cy + 108)),
            ("|<<", (cx - 108, cy)),
            (">>|", (cx + 108, cy)),
        ):
            surf = self.font.render(text, True, (85, 88, 94))
            self.screen.blit(surf, surf.get_rect(center=pos))

        hold_str = "HOLD " if self.emu.hold_switch else ""
        if self.emu.usec_timer < self.emu.power_off_until:
            hold_str += "POWERING OFF "
        status = f"{hold_str}IPS={ips:,} IRQs={self.emu.irq_count} LCD={self.emu.lcd.px_count}"
        st_surf = self.small_font.render(status, True, (70, 74, 80))
        self.screen.blit(st_surf, (14, self.win_h - 24))
        pygame.display.flip()

    def _wheel_angle(self, pos):
        return math.atan2(pos[1] - self.wheel_center[1], pos[0] - self.wheel_center[0])

    def _tap(self, name):
        setattr(self.emu, name, True)
        self.releases[name] = time.perf_counter() + 0.12

    def handle_events(self):
        now = time.perf_counter()
        for name, when in list(self.releases.items()):
            if now >= when:
                setattr(self.emu, name, False)
                del self.releases[name]

        for ev in pygame.event.get():
            if ev.type == pygame.QUIT:
                return False
            elif ev.type == pygame.KEYDOWN:
                k = ev.key
                if k in _KEY_BUTTONS:
                    setattr(self.emu, _KEY_BUTTONS[k], True)
                elif k == pygame.K_UP:
                    self.emu.scroll(-4)
                elif k == pygame.K_DOWN:
                    self.emu.scroll(4)
                elif k == pygame.K_p:  # Power off: hold Play for 4 iPod-seconds
                    self.emu.power_off_until = self.emu.usec_timer + 4_000_000
                    print("[PWR] Holding Play to switch off...")
                elif k == pygame.K_h:
                    self.emu.hold_switch = not self.emu.hold_switch
                elif k == pygame.K_v:
                    self.emu.verbose = not self.emu.verbose
                    print(f"[GUI] verbose={self.emu.verbose}")
                elif k == pygame.K_d:
                    self.emu.trace_left = 60
                elif k == pygame.K_i:
                    self.emu.dump_state("GUI_KEY")
                elif k == pygame.K_r:
                    self.emu.reset()
            elif ev.type == pygame.KEYUP:
                if ev.key in _KEY_BUTTONS:
                    setattr(self.emu, _KEY_BUTTONS[ev.key], False)
            elif ev.type == pygame.MOUSEWHEEL:
                self.emu.scroll(-ev.y * 4)
            elif ev.type == pygame.MOUSEBUTTONDOWN and ev.button == 1:
                dx = ev.pos[0] - self.wheel_center[0]
                dy = ev.pos[1] - self.wheel_center[1]
                dist = math.hypot(dx, dy)
                if dist <= self.wheel_inner_r:
                    self.emu.btn_select = True
                elif dist <= self.wheel_outer_r:
                    # A click is decided on release, so dragging never presses a button
                    if abs(dy) > abs(dx):
                        self.press = "btn_menu" if dy < 0 else "btn_play"
                    else:
                        self.press = "btn_prev" if dx < 0 else "btn_next"
                    self.dragging_wheel = True
                    self.moved = False
                    self.last_angle = self._wheel_angle(ev.pos)
            elif ev.type == pygame.MOUSEBUTTONUP and ev.button == 1:
                if self.press and not self.moved:
                    self._tap(self.press)
                self.press = None
                self.dragging_wheel = False
                self.emu.wheel_touched = False
                self.emu.btn_select = False
            elif ev.type == pygame.MOUSEMOTION and self.dragging_wheel:
                ang = self._wheel_angle(ev.pos)
                diff = (ang - self.last_angle + math.pi) % (2 * math.pi) - math.pi
                step = int(diff / (2 * math.pi / WHEEL_COUNT))
                if step:
                    self.moved = True
                    self.emu.wheel_touched = True
                    self.emu.scroll(step)
                    self.last_angle = ang
        return True


# ---------------------------------------------------------------------------
# Stdin CLI Thread & Main Loop
# ---------------------------------------------------------------------------
def _start_stdin_thread(cmd_q):
    def worker():
        while True:
            try:
                line = sys.stdin.readline()
                if not line:
                    break
                for ch in line.strip().lower():
                    cmd_q.put(ch)
            except Exception:
                break

    threading.Thread(target=worker, daemon=True).start()


def _find_default_ipsw():
    if os.path.exists("iPod_4.3.1.1.ipsw"):
        return "iPod_4.3.1.1.ipsw"
    for fn in sorted(os.listdir(".")):
        if fn.lower().endswith(".ipsw"):
            return fn
    return None


def main():
    parser = argparse.ArgumentParser(description="iPod 4G (PP5020) Unicorn Emulator")
    parser.add_argument("ipsw", nargs="?", default=None, help="Path to .ipsw firmware")
    parser.add_argument("--disk", default="ipod_disk.img", help="Disk image; created if missing")
    parser.add_argument("--verbose", action="store_true", help="Log MMIO (capped)")
    parser.add_argument("--verbose-all", action="store_true", help="Log all MMIO unfiltered")
    parser.add_argument("--trace", type=int, default=0, help="Trace N initial CPU instructions")
    parser.add_argument("--trace-from", type=lambda x: int(x, 0), default=None, help="Start trace at PC")
    parser.add_argument("--no-irq", action="store_true", help="Disable IRQ/FIQ delivery")
    parser.add_argument("--no-cop", action="store_true", help="Disable COP core")
    parser.add_argument("--headless", action="store_true", help="Run without Pygame GUI")
    parser.add_argument("--debug", action="store_true", help="Write diagnostic logs")
    args = parser.parse_args()

    ipsw_path = args.ipsw or _find_default_ipsw()
    if not ipsw_path or not os.path.exists(ipsw_path):
        print("Error: No .ipsw file found. Pass path as first argument.")
        sys.exit(1)

    fw = load_firmware_from_ipsw(ipsw_path)
    emu = IPod4GEmulator(
        fw,
        disk_path=args.disk,
        verbose=args.verbose or args.verbose_all,
        verbose_all=args.verbose_all,
        no_irq=args.no_irq,
        no_cop=args.no_cop,
        debug=args.debug,
    )
    emu.trace_left = args.trace
    emu.trace_from_pc = args.trace_from

    gui = None if args.headless else IPodGUI(emu)

    print("[CLI] Commands: [i]=dump state, [d]=trace 60 insns, [v]=toggle verbose, [r]=reset, [h]=hold, [q]=quit")
    cmd_q = queue.Queue()
    _start_stdin_thread(cmd_q)

    start_t = last_stat_t = last_gui_t = time.perf_counter()
    last_stat_insns = 0
    last_stat_irqs = 0
    ips = 0
    stall_reported = False
    storm_reported = False

    running = True
    while running:
        while not cmd_q.empty():
            ch = cmd_q.get_nowait()
            if ch == "i":
                emu.dump_state("CLI")
            elif ch == "d":
                emu.trace_left = 60
            elif ch == "v":
                emu.verbose = not emu.verbose
                print(f"[CLI] verbose={emu.verbose}")
            elif ch == "r":
                emu.reset()
            elif ch == "h":
                emu.hold_switch = not emu.hold_switch
                print(f"[CLI] hold={emu.hold_switch}")
            elif ch == "q":
                running = False
                break

        if not running:
            break

        for _ in range(8):
            emu.step_slice(cpu_insns=5000, cop_insns=2000, usecs=250)

        now = time.perf_counter()
        if gui is not None and (now - last_gui_t) >= 0.033:
            last_gui_t = now
            if not gui.handle_events():
                break
            gui.render(ips)

        if (now - last_stat_t) >= 1.0:
            dt = now - last_stat_t
            cur_insns = emu.cpu_insns + emu.cop_insns
            ips = int((cur_insns - last_stat_insns) / dt)
            irqs_per_sec = int((emu.irq_count - last_stat_irqs) / dt)
            last_stat_t = now
            last_stat_insns = cur_insns
            last_stat_irqs = emu.irq_count

            cpc = emu.cpu.reg_read(UC_ARM_REG_PC)
            kpc = emu.cop.reg_read(UC_ARM_REG_PC)
            print(
                f"[STAT] IPS={ips:,} CPU=0x{cpc:08X}(slp={int(emu.cpu_sleeping)}) "
                f"COP=0x{kpc:08X}(slp={int(emu.cop_sleeping)}) "
                f"IRQs={emu.irq_count} I2C={emu.i2c.tx_count} "
                f"ATA={emu.ata.cmd_count} LCD={emu.lcd.cmd_count}/{emu.lcd.px_count}"
            )

            # A timer alone can tick often, so only report a high rate as a storm
            if args.debug and not storm_reported and emu.lcd.px_count == 0 and irqs_per_sec > 500:
                storm_reported = True
                emu.dump_state("IRQ_STORM")
            elif args.debug and not stall_reported and emu.lcd.px_count == 0 and (now - start_t) >= 10:
                stall_reported = True
                emu.dump_state("STALL_NO_LCD")

    if gui is not None:
        pygame.quit()


if __name__ == "__main__":
    main()
