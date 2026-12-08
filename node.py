"""EtherChat protocol logic, independent of how frames are actually sent.

A ChatNode is given a `send(dst_mac, payload)` function and is fed every
received frame through `handle(src_mac, payload)`. The real program plugs in
Scapy/Npcap; the tests plug in a simulated (optionally lossy) link.

Features:
  * Discovery: HELLO is broadcast to ff:ff:ff:ff:ff:ff; every node answers
    with a unicast HELLO_REPLY. Like ARP, each node learns nickname -> MAC
    from the source address of frames it receives.
  * Reliable private messages: stop-and-wait. CHAT carries a sequence number,
    the receiver answers with ACK(seq), and the sender retransmits on timeout.
    The receiver drops duplicates (same MAC + seq) but still re-ACKs them,
    in case the first ACK was the frame that got lost.
  * Unreliable broadcast messages (BCAST), like most real link-layer broadcast.
  * Corrupted frames are discarded thanks to the CRC-32 trailer.
"""

import random
import threading
from collections import deque
from typing import Callable

from ethproto import (ACK, BCAST, BROADCAST, BYE, CHAT, HELLO, HELLO_REPLY,
                      FrameError, Message, decode, encode)

SendFn = Callable[[str, bytes], None]


class ChatNode:
    def __init__(self, mac: str, nick: str, send: SendFn,
                 on_message: Callable[[str, str, bool], None] = lambda nick, text, private: None,
                 on_info: Callable[[str], None] = lambda text: None,
                 on_frame: Callable[[str, str, str, Message], None] | None = None,
                 retry_interval: float = 1.0, max_retries: int = 4, drop_rate: float = 0.0):
        self.mac = mac.lower()
        self.nick = nick
        self._send_raw = send
        self.on_message = on_message
        self.on_info = on_info
        self.on_frame = on_frame          # (direction, src, dst, msg) for --verbose
        self.retry_interval = retry_interval
        self.max_retries = max_retries
        self.drop_rate = drop_rate        # simulate a lossy link on receive

        self.peers: dict[str, str] = {}   # nick -> MAC
        self._lock = threading.Lock()
        self._seq = 0
        self._pending: dict[int, threading.Event] = {}
        self._seen: deque[tuple[str, int]] = deque(maxlen=256)
        self.stats = {"sent": 0, "received": 0, "retransmits": 0,
                      "duplicates": 0, "corrupt": 0, "dropped": 0}

    # ---- sending ----------------------------------------------------------
    def _next_seq(self) -> int:
        with self._lock:
            self._seq = (self._seq + 1) & 0xFFFF
            return self._seq

    def _send(self, dst: str, ftype: int, seq: int = 0, text: str = "") -> None:
        msg = Message(ftype, seq, self.nick, text)
        if self.on_frame:
            self.on_frame("tx", self.mac, dst, msg)
        self._send_raw(dst, encode(msg))
        self.stats["sent"] += 1

    def announce(self) -> None:
        """Broadcast a HELLO so other nodes reply and we learn their MACs."""
        self._send(BROADCAST, HELLO)

    def broadcast(self, text: str) -> None:
        self._send(BROADCAST, BCAST, self._next_seq(), text)

    def send_private(self, nick: str, text: str) -> bool:
        """Reliable unicast. Returns True once the peer has ACKed."""
        mac = self.peers.get(nick)
        if mac is None:
            self.on_info(f"unknown peer '{nick}' (try /hello to discover peers)")
            return False
        seq = self._next_seq()
        acked = threading.Event()
        self._pending[seq] = acked
        try:
            for attempt in range(1 + self.max_retries):
                if attempt:
                    self.stats["retransmits"] += 1
                    self.on_info(f"no ACK for seq {seq}, retransmitting ({attempt}/{self.max_retries})")
                self._send(mac, CHAT, seq, text)
                if acked.wait(self.retry_interval):
                    self.on_info(f"delivered to {nick} (ACK seq {seq})")
                    return True
            self.on_info(f"gave up: {nick} did not ACK seq {seq}")
            return False
        finally:
            self._pending.pop(seq, None)

    def leave(self) -> None:
        self._send(BROADCAST, BYE)

    # ---- receiving --------------------------------------------------------
    def handle(self, src: str, payload: bytes) -> None:
        src = src.lower()
        if src == self.mac:
            return                                    # our own frame echoed back
        if self.drop_rate and random.random() < self.drop_rate:
            self.stats["dropped"] += 1
            self.on_info("(simulated loss: dropped an incoming frame)")
            return
        try:
            msg = decode(payload)
        except FrameError as exc:
            self.stats["corrupt"] += 1
            self.on_info(f"discarded frame from {src}: {exc}")
            return
        self.stats["received"] += 1
        if self.on_frame:
            self.on_frame("rx", src, self.mac, msg)

        known = self.peers.get(msg.nick)
        if msg.type != BYE and known != src:
            self.peers[msg.nick] = src                # learn nick -> MAC
            if msg.type != HELLO:
                self.on_info(f"discovered {msg.nick} at {src}")

        if msg.type == HELLO:
            self.on_info(f"{msg.nick} ({src}) says hello")
            self._send(src, HELLO_REPLY)
        elif msg.type == CHAT:
            self._send(src, ACK, msg.seq)             # always (re-)ACK
            if (src, msg.seq) in self._seen:
                self.stats["duplicates"] += 1
                self.on_info(f"duplicate seq {msg.seq} from {msg.nick} ignored (re-ACKed)")
                return
            self._seen.append((src, msg.seq))
            self.on_message(msg.nick, msg.text, True)
        elif msg.type == BCAST:
            self.on_message(msg.nick, msg.text, False)
        elif msg.type == ACK:
            event = self._pending.get(msg.seq)
            if event:
                event.set()
        elif msg.type == BYE:
            self.peers.pop(msg.nick, None)
            self.on_info(f"{msg.nick} left")
