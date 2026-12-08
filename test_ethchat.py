"""Tests for the frame format and the protocol logic.

The protocol is run over a simulated Ethernet segment (a hub that copies
frames between nodes by MAC address), so it can be tested without root,
Npcap or a second machine. The real-network test is the live demo.

Run:  python -m unittest -v test_ethchat.py
"""

import unittest

from ethproto import (ACK, BCAST, BROADCAST, CHAT, HELLO, MAX_DATA, FrameError,
                      Message, decode, encode)
from node import ChatNode


class Hub:
    """A simulated Ethernet segment. `drop(src, dst, payload)` can lose frames."""

    def __init__(self):
        self.nodes: dict[str, ChatNode] = {}
        self.drop = lambda src, dst, payload: False
        self.log: list[tuple[str, str, Message]] = []

    def attach(self, mac, nick, **kw):
        inbox = []
        node = ChatNode(mac, nick, lambda dst, payload, m=mac: self.deliver(m, dst, payload),
                        on_message=lambda n, t, p: inbox.append((n, t, p)),
                        retry_interval=0.05, **kw)
        node.inbox = inbox
        self.nodes[mac] = node
        return node

    def deliver(self, src, dst, payload):
        self.log.append((src, dst, decode(payload)))
        if self.drop(src, dst, payload):
            return
        for mac, node in list(self.nodes.items()):
            if mac != src and (dst == BROADCAST or dst == mac):
                node.handle(src, payload)


A, B, C = "08:00:27:00:00:0a", "08:00:27:00:00:0b", "08:00:27:00:00:0c"


class FrameFormatTests(unittest.TestCase):
    def test_round_trip(self):
        msg = Message(CHAT, 513, "alice", "hello ñ 🙂")
        self.assertEqual(decode(encode(msg)), msg)

    def test_ethernet_padding_is_ignored(self):
        raw = encode(Message(ACK, 7, "bob"))
        self.assertEqual(decode(raw + b"\x00" * 30).seq, 7)

    def test_corruption_detected_by_crc(self):
        raw = bytearray(encode(Message(CHAT, 1, "alice", "attack at dawn")))
        raw[12] ^= 0x01                       # flip one bit in the payload
        with self.assertRaisesRegex(FrameError, "CRC"):
            decode(bytes(raw))

    def test_rejects_foreign_payload(self):
        with self.assertRaises(FrameError):
            decode(b"\x45\x00" + b"\x00" * 40)  # looks like an IPv4 header

    def test_size_limit(self):
        encode(Message(CHAT, 1, "a", "x" * MAX_DATA))
        with self.assertRaises(ValueError):
            encode(Message(CHAT, 1, "a", "x" * (MAX_DATA + 1)))


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.a = self.hub.attach(A, "alice")
        self.b = self.hub.attach(B, "bob")
        self.c = self.hub.attach(C, "carol")

    def test_discovery_learns_macs(self):
        self.a.announce()
        self.assertEqual(self.a.peers, {"bob": B, "carol": C})
        self.assertEqual(self.b.peers["alice"], A)
        hello = self.hub.log[0]
        self.assertEqual((hello[1], hello[2].type), (BROADCAST, HELLO))

    def test_broadcast_reaches_everyone(self):
        self.a.broadcast("hi all")
        self.assertEqual(self.b.inbox, [("alice", "hi all", False)])
        self.assertEqual(self.c.inbox, [("alice", "hi all", False)])

    def test_private_message_is_unicast_and_acked(self):
        self.a.announce()
        self.hub.log.clear()
        self.assertTrue(self.a.send_private("bob", "secret"))
        self.assertEqual(self.b.inbox, [("alice", "secret", True)])
        self.assertEqual(self.c.inbox, [])          # carol's NIC never got it
        types = [(dst, m.type) for _, dst, m in self.hub.log]
        self.assertEqual(types, [(B, CHAT), (A, ACK)])

    def test_lost_chat_is_retransmitted(self):
        self.a.announce()
        lost = []

        def drop_first_chat(src, dst, payload):
            if decode(payload).type == CHAT and not lost:
                lost.append(1)
                return True
            return False
        self.hub.drop = drop_first_chat
        self.assertTrue(self.a.send_private("bob", "are you there?"))
        self.assertEqual(self.a.stats["retransmits"], 1)
        self.assertEqual(self.b.inbox, [("alice", "are you there?", True)])

    def test_lost_ack_causes_duplicate_which_is_ignored(self):
        self.a.announce()
        lost = []

        def drop_first_ack(src, dst, payload):
            if decode(payload).type == ACK and not lost:
                lost.append(1)
                return True
            return False
        self.hub.drop = drop_first_ack
        self.assertTrue(self.a.send_private("bob", "once only"))
        self.assertEqual(self.b.inbox, [("alice", "once only", True)])   # delivered once
        self.assertEqual(self.b.stats["duplicates"], 1)

    def test_gives_up_when_peer_is_gone(self):
        self.a.announce()
        self.hub.drop = lambda src, dst, payload: dst == B
        self.assertFalse(self.a.send_private("bob", "hello?"))
        self.assertEqual(self.a.stats["retransmits"], self.a.max_retries)

    def test_corrupted_frame_discarded(self):
        raw = bytearray(encode(Message(BCAST, 1, "mallory", "hi")))
        raw[-1] ^= 0xFF
        self.b.handle(A, bytes(raw))
        self.assertEqual(self.b.inbox, [])
        self.assertEqual(self.b.stats["corrupt"], 1)

    def test_leave_removes_peer(self):
        self.a.announce()
        self.b.leave()
        self.assertNotIn("bob", self.a.peers)

    def test_survives_heavy_random_loss(self):
        for node in (self.a, self.b):
            node.max_retries = 30
        self.a.announce()
        self.b.drop_rate = 0.4                     # bob loses 40% of incoming frames
        for i in range(10):
            self.assertTrue(self.a.send_private("bob", f"msg {i}"))
        self.assertEqual([t for _, t, _ in self.b.inbox], [f"msg {i}" for i in range(10)])


if __name__ == "__main__":
    unittest.main()
