"""Versioned PE layouts for parser and evidence checks; never executable samples.

The fixtures contain only headers, import metadata, resources and inert padding. Every section
is read-only, has no executable flag, and the entry point is zero. They deliberately
exercise static parsing rather than act as runnable Windows programs.
"""

from __future__ import annotations

import struct

PE_RECIPE_VERSION = 1
_RESOURCE_PROFILES = frozenset({"resource_benign", "resource_suspicious", "resource_limited"})
PE_PROFILES = frozenset({"benign", "suspicious", "truncated"}) | _RESOURCE_PROFILES


def build_pe_fixture(profile: str, *, recipe_version: int = PE_RECIPE_VERSION) -> bytes:
    """Build one small, byte-for-byte reproducible synthetic PE32 fixture."""
    if recipe_version != PE_RECIPE_VERSION or profile not in PE_PROFILES:
        raise ValueError("Unknown PE fixture recipe")

    if profile in _RESOURCE_PROFILES:
        return _resource_fixture(profile)

    suspicious = profile == "suspicious"
    functions = (
        ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
        if suspicious
        else ("GetCurrentProcessId",)
    )
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    # IMAGE_FILE_HEADER: i386, one section, a fixed 2020 UTC timestamp, PE32.
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 1577836800, 0, 0, 0xE0, 0x0102)
    optional = 0x98
    struct.pack_into("<HBBIIIIII", data, optional, 0x10B, 14, 0, 0, 0x200, 0, 0, 0, 0x1000)
    struct.pack_into("<III", data, optional + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into("<HHHHHHI", data, optional + 40, 6, 0, 0, 0, 6, 0, 0)
    struct.pack_into("<IIIHH", data, optional + 56, 0x2000, 0x200, 0, 3, 0x0140)
    struct.pack_into("<IIIIII", data, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    # Import directory, followed by its null descriptor; other directories are empty.
    struct.pack_into("<II", data, optional + 96 + 8, 0x1000, 40)
    section = 0x178
    data[section : section + 8] = b"UPX1\x00\x00\x00\x00" if suspicious else b".rdata\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI", data, section + 8, 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040
    )
    # IMAGE_IMPORT_DESCRIPTOR, DLL name, lookup thunks and address thunks.
    raw = 0x200
    struct.pack_into("<IIIII", data, raw, 0x1060, 0, 0, 0x1040, 0x1080)
    data[raw + 0x40 : raw + 0x40 + 13] = b"KERNEL32.dll\x00"
    name_offset = 0xA0
    for index, function in enumerate(functions):
        entry = b"\x00\x00" + function.encode("ascii") + b"\x00"
        struct.pack_into("<I", data, raw + 0x60 + index * 4, 0x1000 + name_offset)
        struct.pack_into("<I", data, raw + 0x80 + index * 4, 0x1000 + name_offset)
        data[raw + name_offset : raw + name_offset + len(entry)] = entry
        name_offset += (len(entry) + 1) & ~1

    if profile == "truncated":
        # Keep MZ and the PE signature so registry selection remains meaningful,
        # but omit the entire optional header rather than merely pad a bad image.
        return bytes(data[:optional])
    if suspicious:
        data.extend(b"SYNTHETIC STATIC ANALYSIS OVERLAY\n" * 40)
    return bytes(data)


def _resource_fixture(profile: str) -> bytes:
    image = bytearray(build_pe_fixture("benign"))
    resource_rva = 0x2000
    resource_offset = len(image)
    resource_type = 24 if profile == "resource_benign" else 10
    payload = (
        build_pe_fixture("benign")
        if profile == "resource_suspicious"
        else b'<?xml version="1.0"?><assembly manifestVersion="1.0"/>'
    )
    occupied = 0x80 + len(payload)
    raw_size = (occupied + 0x1FF) & ~0x1FF
    section = bytearray(raw_size)
    # Three levels of IMAGE_RESOURCE_DIRECTORY followed by a data entry and UTF-16 name.
    for base, named, key, target in (
        (0, 0, resource_type, 0x80000018),
        (0x18, 1, 0x80000058, 0x80000030),
        (0x30, 0, 1033, 0x48),
    ):
        struct.pack_into("<HHII", section, base + 12, named, 1 - named, key, target)
    section[0x58:0x62] = b"\x04\x00" + "Demo".encode("utf-16-le")
    size = 0x1000 if profile == "resource_limited" else len(payload)
    struct.pack_into("<IIII", section, 0x48, resource_rva + 0x80, size, 0, 0)
    section[0x80:occupied] = payload

    struct.pack_into("<H", image, 0x86, 2)
    struct.pack_into("<I", image, 0x98 + 8, 0x200 + raw_size)
    struct.pack_into("<I", image, 0x98 + 56, 0x3000)
    struct.pack_into("<II", image, 0x98 + 96 + 2 * 8, resource_rva, occupied)
    # Second section is read-only initialized data. The image entry point stays zero.
    struct.pack_into(
        "<8sIIIIIIHHI",
        image,
        0x178 + 40,
        b".rsrc",
        occupied,
        resource_rva,
        raw_size,
        resource_offset,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    image.extend(section)
    if profile == "resource_suspicious":
        image.extend(b"PK\x05\x06" + bytes(18))  # Empty ZIP end-of-central-directory record.
    return bytes(image)
