"""Wire protocol shared by the chat server and client.

Every message on the TCP stream is one *frame*:

    +-----------------+----------------------+---------------------+
    | 4 bytes         | N bytes              | M bytes (optional)  |
    | header length N | JSON header (UTF-8)  | raw binary payload  |
    | big-endian uint |                      | M = header["size"]  |
    +-----------------+----------------------+---------------------+

TCP is a byte stream with no message boundaries, so the length prefix is
what lets the receiver know where one message ends and the next begins.
File contents travel as raw bytes after the header (no base64 overhead).
"""

import hashlib
import json
import socket
import struct

DEFAULT_PORT = 5050
LENGTH_PREFIX = struct.Struct("!I")   # network byte order, unsigned 32-bit
MAX_HEADER_BYTES = 64 * 1024          # reject absurd headers
MAX_FILE_BYTES = 50 * 1024 * 1024     # 50 MB cap per file transfer


class ProtocolError(Exception):
    """Raised when the peer sends something that breaks the protocol."""


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes. recv() may return fewer, so loop until done."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 64 * 1024))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf.extend(chunk)
    return bytes(buf)


def send_msg(sock: socket.socket, header: dict, payload: bytes = b"") -> None:
    """Send one frame. If there is a payload, its size goes in the header."""
    if payload:
        header = {**header, "size": len(payload)}
    body = json.dumps(header).encode("utf-8")
    sock.sendall(LENGTH_PREFIX.pack(len(body)) + body + payload)


def recv_msg(sock: socket.socket) -> tuple[dict, bytes]:
    """Receive one frame and return (header, payload)."""
    (length,) = LENGTH_PREFIX.unpack(recv_exact(sock, LENGTH_PREFIX.size))
    if length > MAX_HEADER_BYTES:
        raise ProtocolError(f"header too large ({length} bytes)")
    try:
        header = json.loads(recv_exact(sock, length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"bad header: {exc}") from exc
    if not isinstance(header, dict) or "type" not in header:
        raise ProtocolError("header must be a JSON object with a 'type'")

    size = header.get("size", 0)
    if not isinstance(size, int) or size < 0 or size > MAX_FILE_BYTES:
        raise ProtocolError(f"bad payload size: {size!r}")
    payload = recv_exact(sock, size) if size else b""
    return header, payload


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
