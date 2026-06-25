#!/usr/bin/env python3
"""flash_and_run.py - Flash any shellcode to PY32F030 for persistent boot.

Accepts either a .elf (extracts RAM address, entry, and binary automatically)
or a raw .bin (requires --ram-addr). Writes a minimal boot stub + shellcode
to flash. On every power-on/reset, the stub copies the shellcode from flash
to its linked RAM address and branches to it.

Flash layout:
  0x08000000 +0x000: Vector table (192 bytes, 48 entries)
                     [0] = Initial SP
                     [1] = Reset vector -> stub (Thumb)
                     [2..47] = Default handler -> stub
             +0x0C0: Copy stub (64 bytes, Thumb machine code)
             +0x100: Shellcode binary (variable length)
"""

import argparse
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Add parent directory for pyrsp import. Imported lazily inside main() so that
# image-building modes (--dump-image) work without the pyrsp device library.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Flash constants
FLASH_BASE = 0x08000000
FLASH_SIZE = 0x10000       # 64KB
SECTOR_SIZE = 4096         # 4KB erase sectors
PAGE_SIZE = 128            # 128-byte programming pages

# Image layout
VECTOR_TABLE_ENTRIES = 48
VECTOR_TABLE_SIZE = VECTOR_TABLE_ENTRIES * 4  # 192 bytes
STUB_SIZE = 64             # padded copy stub

# Optional clock/peripheral init preamble (PY32F030 SystemInit equivalent).
# When enabled, the reset vector points at the preamble, which runs first and
# falls through into the copy stub. See init_preamble.py for rationale: the
# inject-and-run path inherits the original app's clocks, but a cold-flashed
# shellcode boots at 8 MHz with no peripheral clocks unless we set them here.
from init_preamble import build_preamble  # noqa: E402

# Preamble is padded to a 4-byte boundary so the copy stub stays word-aligned.
_PREAMBLE = build_preamble()
PREAMBLE_SIZE = (len(_PREAMBLE) + 3) & ~3   # padded length when included


def parse_elf(path: Path) -> dict:
    """Parse an ARM ELF to extract entry point, load address, SP hint, and binary.
    Uses arm-none-eabi-objcopy for binary extraction and reads ELF header directly.
    """
    data = path.read_bytes()

    # Validate ELF magic
    if data[:4] != b"\x7fELF":
        raise ValueError(f"{path} is not an ELF file")

    # ELF32 header
    e_entry = struct.unpack_from("<I", data, 0x18)[0]
    e_shoff = struct.unpack_from("<I", data, 0x20)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x2E)[0]
    e_shnum = struct.unpack_from("<H", data, 0x30)[0]

    # Parse section headers to find actual load address and BSS end
    # (program headers may have alignment padding that inflates VMA)
    SHF_ALLOC = 0x2
    load_addr = None
    bss_end = 0
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_flags = struct.unpack_from("<I", data, off + 8)[0]
        sh_addr = struct.unpack_from("<I", data, off + 12)[0]
        sh_size = struct.unpack_from("<I", data, off + 20)[0]
        if sh_flags & SHF_ALLOC and sh_addr > 0:
            if load_addr is None or sh_addr < load_addr:
                load_addr = sh_addr
            seg_end = sh_addr + sh_size
            if seg_end > bss_end:
                bss_end = seg_end

    if load_addr is None:
        raise ValueError("No allocated sections in ELF")

    ram_addr = load_addr

    # SP: use SRAM top (stack grows down from top of SRAM)
    # PY32F030 has 8KB SRAM; PY32F003 has 4KB
    # Default to 8KB top; override with --sp for 4KB parts
    sram_top = 0x20002000
    sp = sram_top

    # Extract binary via objcopy
    try:
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
            tmp_path = tmp.name
        subprocess.run(
            ["arm-none-eabi-objcopy", "-O", "binary", str(path), tmp_path],
            capture_output=True, check=True
        )
        binary = Path(tmp_path).read_bytes()
        Path(tmp_path).unlink()
    except FileNotFoundError:
        raise RuntimeError(
            "arm-none-eabi-objcopy not found. Install ARM toolchain or use .bin files."
        )

    return {
        "binary": binary,
        "ram_addr": ram_addr,
        "entry": e_entry,
        "sp": sp,
        "bss_end": bss_end,
    }


def build_flash_image(shellcode: bytes, ram_address: int,
                      sp: int = 0x20002000, init_clocks: bool = False) -> bytes:
    """Build a flash image: vector table + [preamble] + copy stub + shellcode.

    The copy stub is hand-assembled Thumb code that copies the shellcode
    from flash to RAM and branches to it.

    If init_clocks is True, a clock/peripheral init preamble is placed between
    the vector table and the copy stub, and the reset vector points at it. The
    preamble configures HSI=24MHz + GPIO/ADC/timer/RTC clocks, then falls
    through into the copy stub.
    """
    preamble = bytearray(_PREAMBLE) if init_clocks else b""
    if init_clocks:
        # Pad preamble so the copy stub stays word-aligned.
        while len(preamble) % 4:
            preamble += b"\x00"
    preamble_size = len(preamble)

    stub_offset = VECTOR_TABLE_SIZE + preamble_size
    shellcode_offset = stub_offset + STUB_SIZE

    shellcode_flash_addr = FLASH_BASE + shellcode_offset
    shellcode_len_aligned = (len(shellcode) + 3) & ~3

    # --- Thumb copy stub ---
    #
    # Offset  Instruction            Description
    # 0x00    ldr r0, [pc, #0x14]    r0 = dst (RAM address)
    # 0x02    ldr r1, [pc, #0x18]    r1 = src (flash address)
    # 0x04    ldr r2, [pc, #0x1C]    r2 = byte count
    # 0x06    ldr r4, [pc, #0x20]    r4 = entry point (RAM | 1)
    # 0x08    ldr r3, [r1, #0]       copy loop: load word
    # 0x0A    str r3, [r0, #0]       store word
    # 0x0C    adds r0, #4            advance dst
    # 0x0E    adds r1, #4            advance src
    # 0x10    subs r2, #4            decrement count
    # 0x12    bne 0x08               loop
    # 0x14    bx r4                  jump to RAM entry
    # 0x16    nop                    alignment
    # 0x18    .word dst              literal pool
    # 0x1C    .word src
    # 0x20    .word count
    # 0x24    .word entry

    def thumb_ldr_pc(rt, instr_offset, literal_offset):
        """Encode: ldr Rt, [PC, #imm]  (Thumb-1 PC-relative load)."""
        pc = (instr_offset + 4) & ~3
        imm = literal_offset - pc
        assert 0 <= imm < 1024 and imm % 4 == 0
        return struct.pack("<H", 0x4800 | (rt << 8) | (imm // 4))

    stub = bytearray()
    stub += thumb_ldr_pc(0, 0x00, 0x18)
    stub += thumb_ldr_pc(1, 0x02, 0x1C)
    stub += thumb_ldr_pc(2, 0x04, 0x20)
    stub += thumb_ldr_pc(4, 0x06, 0x24)
    stub += struct.pack("<H", 0x680B)      # ldr r3, [r1, #0]
    stub += struct.pack("<H", 0x6003)      # str r3, [r0, #0]
    stub += struct.pack("<H", 0x3004)      # adds r0, #4
    stub += struct.pack("<H", 0x3104)      # adds r1, #4
    stub += struct.pack("<H", 0x3A04)      # subs r2, #4
    stub += struct.pack("<H", 0xD1F9)      # bne -14
    stub += struct.pack("<H", 0x4720)      # bx r4
    stub += struct.pack("<H", 0xBF00)      # nop
    stub += struct.pack("<I", ram_address)
    stub += struct.pack("<I", shellcode_flash_addr)
    stub += struct.pack("<I", shellcode_len_aligned)
    stub += struct.pack("<I", ram_address | 1)  # Thumb entry
    # Trap handler (b .) at the end of the stub region. All fault/default
    # vectors point here, NOT at the copy stub: an application that seeds its
    # own RAM vector table by copying this flash table (when VTOR is still 0 at
    # cold boot) would otherwise install the copy-stub address as every default
    # handler, so any stray exception would re-run the loader -> HardFault.
    # A 2-byte infinite loop is a safe, inert default handler.
    trap_off_in_stub = len(stub)
    stub += struct.pack("<H", 0xE7FE)      # b .  (trap: spin forever)
    stub += b"\x00" * (STUB_SIZE - len(stub))
    trap_entry = FLASH_BASE + stub_offset + trap_off_in_stub + 1  # Thumb bit

    # --- Vector table ---
    # Reset vector points at the preamble when present (it falls through into
    # the stub), otherwise straight at the stub. All other vectors point at the
    # inert trap handler.
    stub_entry = FLASH_BASE + stub_offset + 1  # Thumb bit
    reset_entry = (FLASH_BASE + VECTOR_TABLE_SIZE + 1) if init_clocks else stub_entry
    vectors = struct.pack("<I", sp)
    vectors += struct.pack("<I", reset_entry)
    for _ in range(VECTOR_TABLE_ENTRIES - 2):
        vectors += struct.pack("<I", trap_entry)

    return vectors + bytes(preamble) + bytes(stub) + shellcode


def pad_to_page(data: bytes) -> bytes:
    """Pad data to a multiple of PAGE_SIZE with 0xFF."""
    remainder = len(data) % PAGE_SIZE
    if remainder:
        data += b"\xff" * (PAGE_SIZE - remainder)
    return data


def flash_write(mcu, image: bytes, verify: bool = False):
    """Erase and program flash with the given image."""
    if len(image) > FLASH_SIZE:
        raise ValueError(f"Image too large: {len(image)} > {FLASH_SIZE}")

    padded = pad_to_page(image)
    num_pages = len(padded) // PAGE_SIZE
    num_sectors = (len(padded) + SECTOR_SIZE - 1) // SECTOR_SIZE

    print(f"  {len(image)} bytes -> {num_pages} pages, {num_sectors} sector(s)")

    for i in range(num_sectors):
        addr = FLASH_BASE + i * SECTOR_SIZE
        mcu.flash_erase_page(addr)
        print(f"  Erased 0x{addr:08X}")

    programmed = 0
    for i in range(num_pages):
        page_addr = FLASH_BASE + i * PAGE_SIZE
        page_data = padded[i * PAGE_SIZE:(i + 1) * PAGE_SIZE]
        if page_data == b"\xff" * PAGE_SIZE:
            continue
        mcu.flash_program_page_128(page_addr, page_data)
        programmed += 1

    print(f"  Programmed {programmed} pages")

    if verify:
        print("  Verifying...", end="")
        errors = 0
        for i in range(0, len(image), 4):
            expected = int.from_bytes(image[i:i+4].ljust(4, b"\xff"), "little")
            actual = mcu.read_u32(FLASH_BASE + i)
            if actual != expected:
                if errors == 0:
                    print()
                print(f"    MISMATCH 0x{FLASH_BASE+i:08X}: "
                      f"0x{expected:08X} != 0x{actual:08X}")
                errors += 1
                if errors > 10:
                    break
        if errors == 0:
            print(f" OK ({len(image)} bytes)")
        else:
            raise RuntimeError(f"Verification FAILED ({errors} errors)")


def vflash_write(mcu, image: bytes, verify: bool = False):
    """Program flash via the GDB flash protocol (vFlashErase/Write/Done).

    Black Magic Probe owns this target's flash (it advertises a flash memory
    map). It only unlocks flash inside its own vFlashWrite handler, so manual
    FLASH_KEYR programming via bare 'M' writes is silently ignored. This path
    drives the probe's native flash driver, which is the supported mechanism.
    """
    if len(image) > FLASH_SIZE:
        raise ValueError(f"Image too large: {len(image)} > {FLASH_SIZE}")

    rsp = mcu.rsp

    # Pad to a whole number of flash pages with 0xFF (erased value). BMP's flash
    # driver programs page-aligned, so every chunk boundary (including the last)
    # must land on a page boundary.
    image = pad_to_page(image)

    # Erase whole sectors covering the image. BMP reports 0x1000 blocksize.
    num_sectors = (len(image) + SECTOR_SIZE - 1) // SECTOR_SIZE
    for i in range(num_sectors):
        addr = FLASH_BASE + i * SECTOR_SIZE
        reply = rsp.fetch(b"vFlashErase:%x,%x" % (addr, SECTOR_SIZE))
        if reply != b"OK":
            raise RuntimeError(f"vFlashErase 0x{addr:08X} failed: {reply!r}")
        print(f"  Erased 0x{addr:08X}")

    # Size each vFlashWrite payload to fit the probe's advertised PacketSize.
    # BMP reports PacketSize=0x400 (1024 bytes); a 4 KB sector payload overflows
    # the probe's RX buffer, so it never ACKs and pyrsp dies with "retry fail".
    # Multiple contiguous vFlashWrites within one erased block are legal as long
    # as each starts where the previous left off (the E79 seen previously came
    # from a *misaligned* split, not from splitting itself). Budget for the
    # "vFlashWrite:%x:" header and worst-case RSP escaping (every payload byte
    # could be doubled), so cap the payload well under PacketSize.
    # Determine the probe's max packet size. This pyrsp build has no
    # get_packet_size() helper, but exposes the negotiated feature dict; read
    # PacketSize from there with a conservative fallback if it's absent.
    try:
        pkt_size = int(rsp.feats[b"PacketSize"], 16)
    except (KeyError, AttributeError, TypeError, ValueError):
        pkt_size = 0x400  # BMP default observed in the connect log
    max_payload = max(128, (pkt_size - 32) // 2)
    # Keep payload a power-of-two-ish page multiple for tidy addressing.
    write_chunk = min(SECTOR_SIZE, (max_payload // PAGE_SIZE) * PAGE_SIZE or PAGE_SIZE)

    verbose = getattr(mcu, "verbose", False)
    print(f"  Writing {len(image)} bytes in {write_chunk}-byte chunks "
          f"(PacketSize={pkt_size})")
    written = 0
    offset = 0
    while offset < len(image):
        chunk = image[offset:offset + write_chunk]
        addr = FLASH_BASE + offset
        # NOTE: do NOT pre-escape the binary payload. pyrsp's pack() already
        # escapes RSP-special bytes ($ # } *) when framing the packet; escaping
        # here too would double-escape and corrupt those bytes in flash.
        pkt = b"vFlashWrite:%x:" % addr + chunk
        # Under --verbose, report each chunk *before* sending so a hang/fault is
        # pinned to a specific offset. The raised RuntimeError already carries
        # the offset + bytes-written + reply, so a non-verbose run loses nothing
        # diagnostically.
        if verbose:
            print(f"    vFlashWrite 0x{addr:08X} (+{len(chunk)}B)...", end="", flush=True)
        try:
            reply = rsp.fetch(pkt)
        except Exception as e:
            if verbose:
                print(" EXC", flush=True)
            raise RuntimeError(
                f"vFlashWrite 0x{addr:08X} raised after {written}B written: "
                f"{type(e).__name__}: {e}") from e
        if reply != b"OK":
            if verbose:
                print(" BAD", flush=True)
            raise RuntimeError(f"vFlashWrite 0x{addr:08X} failed after "
                               f"{written}B written: {reply!r}")
        if verbose:
            print(" OK", flush=True)
        written += len(chunk)
        offset += len(chunk)
    print(f"  Wrote {written} bytes")

    reply = rsp.fetch(b"vFlashDone")
    if reply != b"OK":
        raise RuntimeError(f"vFlashDone failed: {reply!r}")
    print("  Flash committed")

    if verify:
        print("  Verifying...", end="")
        # Read back in blocks via raw 'm addr,len' and RLE-decode the hex reply.
        # (mcu.read_u32 / rsp.dump don't RLE-decode 'm' replies, so they
        # mis-parse any run of repeated bytes; flash is full of them.)
        from pyrsp_py32f003 import gdb_rle_decode
        read_block = 256
        actual = bytearray()
        addr = FLASH_BASE
        while len(actual) < len(image):
            n = min(read_block, len(image) - len(actual))
            reply = rsp.fetch(b"m%x,%x" % (addr, n)).decode("ascii")
            hexstr = gdb_rle_decode(reply)
            if len(hexstr) != n * 2:
                raise RuntimeError(
                    f"Readback length mismatch at 0x{addr:08X}: "
                    f"got {len(hexstr)//2} bytes, expected {n}")
            actual += bytes.fromhex(hexstr)
            addr += n
        if bytes(actual) == image:
            print(f" OK ({len(image)} bytes)")
        else:
            errors = sum(1 for a, b in zip(actual, image) if a != b)
            first = next(i for i, (a, b) in enumerate(zip(actual, image)) if a != b)
            print()
            raise RuntimeError(
                f"Verification FAILED ({errors} byte(s); first at "
                f"0x{FLASH_BASE+first:08X}: "
                f"flash=0x{actual[first]:02X} != image=0x{image[first]:02X})")


def main():
    parser = argparse.ArgumentParser(
        description="Flash shellcode to PY32F030 for persistent boot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Accepts .elf or .bin files:
  .elf: Extracts RAM address, entry point, and binary automatically
  .bin: Requires --ram-addr (entry = start of binary)

Flash layout:
  0x08000000: Vector table (192B) + copy stub (64B) + shellcode
  On reset, stub copies shellcode from flash to RAM and branches.

Examples:
  python3 flash_and_run.py ../rtc-switch-monitor/build/shellcode.elf
  python3 flash_and_run.py ../rtc-switch-monitor/build/shellcode.elf --verify
  python3 flash_and_run.py shellcode.bin --ram-addr 0x20000800
  python3 flash_and_run.py shellcode.elf --dump-image flash.bin
        """
    )

    parser.add_argument("input_file", help="Shellcode .elf or .bin file")
    parser.add_argument("-d", "--device", default="127.0.0.1:1337",
                        help="GDB device (default: 127.0.0.1:1337)")
    parser.add_argument("-v", "--verify", action="store_true",
                        help="Verify flash after programming")
    parser.add_argument("--no-reset", action="store_true",
                        help="Do not reset MCU after flashing")
    parser.add_argument("--ram-addr", type=lambda x: int(x, 0), default=None,
                        help="RAM address (required for .bin, auto-detected for .elf)")
    parser.add_argument("--sp", type=lambda x: int(x, 0), default=None,
                        help="Initial stack pointer (default: auto from ELF or 0x20002000)")
    parser.add_argument("--dump-image", type=str, default=None,
                        help="Save flash image to file instead of flashing")
    parser.add_argument("--reset-first", action="store_true",
                        help="Reset and halt the MCU before flashing.")
    parser.add_argument("--manual-flash", action="store_true",
                        help="Use legacy manual FLASH_KEYR unlock + page program "
                             "instead of the probe-native vFlash path. Does not "
                             "work through a Black Magic Probe.")
    parser.add_argument("--init-clocks", action="store_true",
                        help="Prepend a clock/peripheral init preamble (HSI 24MHz "
                             "+ GPIO/ADC/timer/RTC clocks). Needed for shellcode "
                             "that assumed the original app already configured them.")
    parser.add_argument("--disable-chargers", action="store_true",
                        help="BD0053 only: drive PB4 (U1) and PF1 (U4) high after "
                             "attach to disable the LiPo chargers before flashing. "
                             "Prevents charger inrush from browning out VDD (MCU "
                             "runs straight off the LiPo) and faulting SWD mid-flash.")

    args = parser.parse_args()

    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: {input_path} not found")
        return 1

    # Determine if ELF or raw binary
    header = input_path.read_bytes()[:4]
    is_elf = (header == b"\x7fELF")

    if is_elf:
        print(f"Parsing ELF: {input_path}")
        info = parse_elf(input_path)
        shellcode = info["binary"]
        ram_addr = args.ram_addr or info["ram_addr"]
        sp = args.sp or info["sp"]
        print(f"  Entry:    0x{info['entry']:08X}")
        print(f"  RAM addr: 0x{ram_addr:08X}")
        print(f"  BSS end:  0x{info['bss_end']:08X}")
        print(f"  SP:       0x{sp:08X}")
        print(f"  Binary:   {len(shellcode)} bytes")
    else:
        if args.ram_addr is None:
            print("Error: --ram-addr required for .bin files")
            return 1
        shellcode = input_path.read_bytes()
        ram_addr = args.ram_addr
        sp = args.sp or 0x20002000
        print(f"Raw binary: {len(shellcode)} bytes from {input_path}")
        print(f"  RAM addr: 0x{ram_addr:08X}")
        print(f"  SP:       0x{sp:08X}")

    # Code offset depends on whether the init preamble is included.
    code_offset = VECTOR_TABLE_SIZE + STUB_SIZE
    if args.init_clocks:
        code_offset += PREAMBLE_SIZE
    if len(shellcode) + code_offset > FLASH_SIZE:
        print(f"Error: shellcode too large ({len(shellcode)} bytes, "
              f"max {FLASH_SIZE - code_offset})")
        return 1

    image = build_flash_image(shellcode, ram_addr, sp=sp,
                              init_clocks=args.init_clocks)
    if args.init_clocks:
        print(f"  Clock init preamble: {PREAMBLE_SIZE} bytes "
              f"(HSI 24MHz + GPIO/ADC/timer/RTC clocks)")
    _pre = PREAMBLE_SIZE if args.init_clocks else 0
    print(f"Flash image: {len(image)} bytes "
          f"(vectors:{VECTOR_TABLE_SIZE} + preamble:{_pre} + "
          f"stub:{STUB_SIZE} + code:{len(shellcode)})")

    if args.dump_image:
        Path(args.dump_image).write_bytes(image)
        print(f"Saved to {args.dump_image}")
        return 0

    from pyrsp_py32f003 import PY32F003
    try:
        with PY32F003(verbose=True, device=args.device) as mcu:
            if args.reset_first:
                print("Resetting and halting before flash...")
                mcu.reset(halt_immediately=True)

            if args.disable_chargers:
                print("Disabling BD0053 LiPo chargers before flash...")
                mcu.disable_chargers_bd0053()

            t0 = time.time()
            if args.manual_flash:
                # Legacy path: manual FLASH_KEYR unlock + page program. Does NOT
                # work through a Black Magic Probe (BMP owns the flash and
                # ignores bare 'M' writes to the flash region); kept for probes
                # that expose raw register access without a flash driver.
                print("Preparing flash (manual KEYR path)...")
                mcu.prepare_for_flash_programming()
                flash_write(mcu, image, verify=args.verify)
            else:
                # Default: drive the probe's native flash driver via the GDB
                # flash protocol (vFlashErase/Write/Done). This is the supported
                # path for Black Magic Probe, which unlocks flash internally.
                print("Flashing via probe (vFlash)...")
                vflash_write(mcu, image, verify=args.verify)
            print(f"  Done in {time.time()-t0:.1f}s")

            if not args.no_reset:
                print("Resetting...")
                mcu.reset()
                # The probe leaves the core HALTED after reset (and the GDB
                # connect sets a breakpoint). Without an explicit resume the
                # firmware never actually runs — the device looks dead even
                # though flash is correct. Resume so it executes.
                mcu.resume()
                print("Running! Firmware persists across power cycles.")
            else:
                print("Halted. Reset or power-cycle to run.")

            return 0
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    exit(main())
