"""Deterministic MS-SHLLINK records pointing to synthetic text documents."""

import struct


def build_lnk_fixture(profile: str, *, recipe_version: int) -> bytes:
    if (
        not isinstance(recipe_version, int)
        or isinstance(recipe_version, bool)
        or recipe_version != 1
    ):
        raise ValueError("Unknown LNK fixture recipe version")
    header = bytearray(76)
    struct.pack_into("<I", header, 0, len(header))
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 60, 1)  # SW_SHOWNORMAL

    if profile == "network":
        # LinkInfo with an ANSI CommonNetworkRelativeLink and CommonPathSuffix.
        share = b"\\\\fixture.invalid\\docs\0"
        network = struct.pack("<5I", 20 + len(share), 0, 20, 0, 0) + share
        suffix = b"reader.txt\0"
        link_info = struct.pack(
            "<7I", 28 + len(network) + len(suffix), 28, 2, 0, 0, 28, 28 + len(network)
        )
        struct.pack_into("<I", header, 20, 0x02 | 0x20 | 0x80)
        return bytes(header) + link_info + network + suffix + _string_data("edition two") + bytes(4)

    if profile not in {"relative", "truncated"}:
        raise ValueError("Unknown LNK fixture profile")
    flags = 0x04 | 0x08 | 0x80
    data = _string_data("Fixture 說明") + _string_data(".\\notes\\reader.txt")
    if profile == "truncated":
        flags |= 0x20
        # Declare two UTF-16 code units for the final field, store just one.
        data += struct.pack("<H", 2) + "A".encode("utf-16le")
    else:
        data += bytes(4)  # TerminalBlock
    struct.pack_into("<I", header, 20, flags)
    return bytes(header) + data


def _string_data(text: str) -> bytes:
    value = text.encode("utf-16le")
    return struct.pack("<H", len(value) // 2) + value
