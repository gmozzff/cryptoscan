"""Lightweight ELF, PE, ESP32 image, and raw binary container parser."""

from __future__ import annotations

import struct

from .models import ContainerInfo, SectionSpan

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"PE\x00\x00"
_SHT_NOBITS = 8
_SHF_EXECINSTR = 0x4
_IMAGE_SCN_MEM_EXECUTE = 0x20000000


def _read_c_str(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("utf-8", errors="replace")


def _parse_elf_sections(data: bytes) -> ContainerInfo:
    ei_class = data[4]
    ei_data = data[5]
    bits = 64 if ei_class == 2 else (32 if ei_class == 1 else 0)
    if bits == 0 or ei_data not in (1, 2):
        return ContainerInfo(format_name="RAW", file_size=len(data))
    if bits == 64 and len(data) < 64:
        return ContainerInfo(format_name="ELF64", file_size=len(data))
    if bits == 32 and len(data) < 52:
        return ContainerInfo(format_name="ELF32", file_size=len(data))

    ep = "<" if ei_data == 1 else ">"
    if bits == 64:
        _, _, _, _, _, e_shoff, _, _, _, _, e_shent, e_shnum, e_shstrndx = struct.unpack_from(
            f"{ep}HHIQQQIHHHHHH", data, 16
        )
        min_sh = 64
    else:
        _, _, _, _, _, e_shoff, _, _, _, _, e_shent, e_shnum, e_shstrndx = struct.unpack_from(
            f"{ep}HHIIIIIHHHHHH", data, 16
        )
        min_sh = 40

    sections: list[SectionSpan] = []
    if e_shoff > 0 and e_shnum > 0 and e_shent >= min_sh and e_shoff < len(data):
        max_sh = min(e_shnum, (len(data) - e_shoff) // e_shent + 1)
        raw_sh: list[tuple[int, int, int, int, int, int]] = []
        for i in range(max_sh):
            off = e_shoff + i * e_shent
            if off + min_sh > len(data):
                break
            if bits == 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{ep}IIQQQQ", data, off
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{ep}IIIIII", data, off
                )
            raw_sh.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

        shstr = b""
        if 0 <= e_shstrndx < len(raw_sh):
            _, _, _, _, str_off, str_sz = raw_sh[e_shstrndx]
            if 0 <= str_off < len(data) and str_sz > 0:
                shstr = data[str_off : min(len(data), str_off + str_sz)]

        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in raw_sh:
            if sh_type == _SHT_NOBITS or sh_size <= 0 or sh_offset >= len(data):
                continue
            bounded_sz = min(sh_size, len(data) - sh_offset)
            name = _read_c_str(shstr, sh_name) if shstr else ""
            if not name:
                continue
            sections.append(
                SectionSpan(
                    name=name,
                    offset=sh_offset,
                    size=bounded_sz,
                    vaddr=sh_addr if sh_addr else None,
                    executable=bool(sh_flags & _SHF_EXECINSTR),
                )
            )

    return ContainerInfo(format_name=f"ELF{bits}", file_size=len(data), sections=sections)


def _parse_pe_sections(data: bytes) -> ContainerInfo | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off < 64 or pe_off + 24 > len(data):
        return None
    if data[pe_off : pe_off + 4] != _PE_MAGIC:
        return None

    _machine, num_sections, _, _, _, opt_hdr_size, _chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    image_base = 0
    fmt_name = "PE"
    if opt_hdr_size >= 2 and opt_off + 2 <= len(data):
        (magic,) = struct.unpack_from("<H", data, opt_off)
        if magic == 0x20B:
            fmt_name = "PE64"
            if opt_hdr_size >= 32 and opt_off + 32 <= len(data):
                (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
        elif magic == 0x10B:
            fmt_name = "PE32"
            if opt_hdr_size >= 32 and opt_off + 32 <= len(data):
                (image_base,) = struct.unpack_from("<I", data, opt_off + 28)

    sec_table_off = opt_off + opt_hdr_size
    sections: list[SectionSpan] = []
    if sec_table_off < len(data) and num_sections > 0:
        max_secs = min(num_sections, (len(data) - sec_table_off) // 40)
        for i in range(max_secs):
            off = sec_table_off + i * 40
            raw_name = data[off : off + 8].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace").strip() or f"sec_{i}"
            _vsize, vaddr_rva, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
            if raw_size <= 0 or raw_ptr >= len(data):
                continue
            bounded_sz = min(raw_size, len(data) - raw_ptr)
            sections.append(
                SectionSpan(
                    name=name,
                    offset=raw_ptr,
                    size=bounded_sz,
                    vaddr=(image_base + vaddr_rva) if image_base else vaddr_rva,
                    executable=bool(chars & _IMAGE_SCN_MEM_EXECUTE),
                )
            )

    return ContainerInfo(format_name=fmt_name, file_size=len(data), sections=sections)


def detect_container(data: bytes) -> ContainerInfo:
    """Detect binary container format (ELF, PE, ESP32, or RAW) and extract section spans."""
    if len(data) >= 4 and data[:4] == _ELF_MAGIC:
        return _parse_elf_sections(data)
    pe_info = _parse_pe_sections(data)
    if pe_info is not None:
        return pe_info
    if len(data) >= 24 and data[0] == 0xE9 and data[1] <= 16:
        return ContainerInfo(format_name="ESP32", file_size=len(data))
    return ContainerInfo(format_name="RAW", file_size=len(data))
