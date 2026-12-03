"""Independent synthetic classic-PCAP fixtures; never capture real traffic."""
from __future__ import annotations

import struct


PAYLOAD_SENTINEL = b"P100_SYNTHETIC_PAYLOAD_MUST_NOT_BE_PRINTED_049"
SOURCE = bytes((198, 51, 100, 10))
DESTINATION = bytes((203, 0, 113, 20))
ETHERNET = bytes.fromhex("0200000000020200000000010800")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(protocol: int, transport: bytes, *, options: bytes = b"",
         fragment: int = 0x4000, total_length: int | None = None) -> bytes:
    if len(options) % 4 or len(options) > 40:
        raise ValueError("IPv4 options must occupy whole words within the header bound")
    header_length = 20 + len(options)
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | (header_length // 4), 0,
                         header_length + len(transport) if total_length is None else total_length,
                         0x0049, fragment, 64, protocol, 0, SOURCE, DESTINATION) + options
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return ETHERNET + header + transport


def tcp(payload: bytes = PAYLOAD_SENTINEL, *, ip_options: bytes = b"",
        tcp_options: bytes = b"", flags: int = 2) -> bytes:
    if len(tcp_options) % 4 or len(tcp_options) > 40:
        raise ValueError("TCP options must occupy whole words within the header bound")
    segment = struct.pack("!HHIIBBHHH", 12000, 443, 1, 0,
                          ((20 + len(tcp_options)) // 4) << 4, flags, 1024, 0, 0)
    return ipv4(6, segment + tcp_options + payload, options=ip_options)


def udp(payload: bytes = PAYLOAD_SENTINEL, *, declared_length: int | None = None) -> bytes:
    segment = struct.pack("!HHHH", 12000, 53,
                          8 + len(payload) if declared_length is None else declared_length, 0)
    return ipv4(17, segment + payload)


def ethernet_other(ether_type: int = 0x86DD, payload: bytes = b"\x60" + b"\x00" * 39) -> bytes:
    return ETHERNET[:12] + struct.pack("!H", ether_type) + payload


def pcap(records: list[bytes | tuple[bytes, int]], *, endian: str = "little",
         nanoseconds: bool = False, snaplen: int = 65535,
         seconds: int = 1, fraction: int = 123) -> bytes:
    """A tuple supplies a wire/original length distinct from captured bytes."""
    order = "<" if endian == "little" else ">"
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    result = bytearray(struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, snaplen, 1))
    for record in records:
        frame, original = record if isinstance(record, tuple) else (record, len(record))
        result.extend(struct.pack(order + "IIII", seconds, fraction, len(frame), original))
        result.extend(frame)
    return bytes(result)
