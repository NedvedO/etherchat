"""EtherChat wire format: what goes inside the payload of an Ethernet frame.

The Ethernet header itself (destination MAC, source MAC, EtherType) is built
by Scapy. EtherType 0x88B5 is reserved by IEEE 802 for "local experimental"
use, so it will not collide with IPv4 (0x0800), ARP (0x0806) or IPv6 (0x86DD).
There is no IP header anywhere: frames are addressed only by MAC address.

Ethernet payload layout (all integers big-endian):

    offset  size  field
    0       2     magic      b"EC"  (quick sanity check)
    2       1     version    1
    3       1     type       HELLO / HELLO_REPLY / CHAT / BCAST / ACK / BYE
    4       2     seq        sequence number (CHAT and its ACK share it)
    6       1     nick_len   length of the sender's nickname
    7       2     data_len   length of the message text
    9       n     nick       UTF-8
    9+n     m     data       UTF-8 message text
    9+n+m   4     crc32      CRC-32 over every byte before it

The NIC may append padding to reach Ethernet's 46-byte minimum payload; the
length fields let the receiver ignore it.
"""

import struct
import zlib
from dataclasses import dataclass

ETHERTYPE = 0x88B5
BROADCAST = "ff:ff:ff:ff:ff:ff"
MAGIC = b"EC"
VERSION = 1

HELLO, HELLO_REPLY, CHAT, BCAST, ACK, BYE = range(1, 7)
TYPE_NAMES = {HELLO: "HELLO", HELLO_REPLY: "HELLO_REPLY", CHAT: "CHAT",
              BCAST: "BCAST", ACK: "ACK", BYE: "BYE"}

HEADER = struct.Struct("!2sBBHBH")   # 9 bytes
CRC = struct.Struct("!I")            # 4 bytes
ETH_MTU = 1500                       # max Ethernet payload
MAX_NICK = 20
MAX_DATA = ETH_MTU - HEADER.size - MAX_NICK - CRC.size   # 1467 bytes


class FrameError(ValueError):
    """The payload is not a valid EtherChat message."""


@dataclass
class Message:
    type: int
    seq: int
    nick: str
    text: str = ""

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.type, f"type{self.type}")


def encode(msg: Message) -> bytes:
    nick = msg.nick.encode("utf-8")
    data = msg.text.encode("utf-8")
    if not 0 < len(nick) <= MAX_NICK:
        raise ValueError(f"nickname must be 1-{MAX_NICK} bytes")
    if len(data) > MAX_DATA:
        raise ValueError(f"message too long ({len(data)} > {MAX_DATA} bytes)")
    body = HEADER.pack(MAGIC, VERSION, msg.type, msg.seq & 0xFFFF, len(nick), len(data)) + nick + data
    return body + CRC.pack(zlib.crc32(body))


def decode(payload: bytes) -> Message:
    if len(payload) < HEADER.size + CRC.size:
        raise FrameError("too short")
    magic, version, ftype, seq, nick_len, data_len = HEADER.unpack_from(payload)
    if magic != MAGIC or version != VERSION:
        raise FrameError("not an EtherChat v1 frame")
    end = HEADER.size + nick_len + data_len
    if len(payload) < end + CRC.size:
        raise FrameError("truncated")
    (crc,) = CRC.unpack_from(payload, end)
    if crc != zlib.crc32(payload[:end]):
        raise FrameError("CRC mismatch (corrupted frame)")
    if ftype not in TYPE_NAMES:
        raise FrameError(f"unknown type {ftype}")
    try:
        nick = payload[HEADER.size:HEADER.size + nick_len].decode("utf-8")
        text = payload[HEADER.size + nick_len:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FrameError("bad UTF-8") from exc
    return Message(ftype, seq, nick, text)
