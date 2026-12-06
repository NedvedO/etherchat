"""End-to-end tests: a real server on a real TCP socket, with test clients.

Run:  python -m unittest -v test_chat.py
"""

import os
import socket
import threading
import unittest

from protocol import recv_msg, send_msg, sha256
from server import ChatServer


class TestClient:
    def __init__(self, port: int, nick: str):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        send_msg(self.sock, {"type": "hello", "nick": nick})
        self.welcome, _ = recv_msg(self.sock)

    def send(self, header, payload=b""):
        send_msg(self.sock, header, payload)

    def recv(self):
        return recv_msg(self.sock)

    def recv_until(self, kind):
        """Skip join/leave notices until a frame of the given type arrives."""
        while True:
            header, payload = self.recv()
            if header["type"] == kind:
                return header, payload

    def close(self):
        self.sock.close()


class ChatServerTests(unittest.TestCase):
    def setUp(self):
        self.server = ChatServer("127.0.0.1", 0)   # port 0 = pick a free port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.server.shutdown()

    def connect(self, nick):
        c = TestClient(self.server.port, nick)
        self.clients.append(c)
        return c

    def test_welcome_lists_users(self):
        a = self.connect("alice")
        self.assertEqual(a.welcome["type"], "welcome")
        b = self.connect("bob")
        self.assertEqual(b.welcome["users"], ["alice", "bob"])
        self.assertIn("bob joined", a.recv_until("system")[0]["text"])

    def test_duplicate_nick_rejected(self):
        self.connect("alice")
        dup = self.connect("alice")
        self.assertEqual(dup.welcome["type"], "error")

    def test_broadcast_chat(self):
        a, b, c = self.connect("alice"), self.connect("bob"), self.connect("carol")
        a.send({"type": "chat", "text": "hello all"})
        for other in (b, c):
            h, _ = other.recv_until("chat")
            self.assertEqual((h["from"], h["text"]), ("alice", "hello all"))

    def test_direct_message(self):
        a, b = self.connect("alice"), self.connect("bob")
        a.send({"type": "dm", "to": "bob", "text": "secret"})
        h, _ = b.recv_until("dm")
        self.assertEqual((h["from"], h["text"]), ("alice", "secret"))
        a.send({"type": "dm", "to": "nobody", "text": "x"})
        self.assertIn("no user", a.recv_until("error")[0]["text"])

    def test_file_transfer_integrity(self):
        a, b = self.connect("alice"), self.connect("bob")
        data = os.urandom(3 * 1024 * 1024)   # 3 MB of random bytes
        a.send({"type": "file", "name": "blob.bin", "to": "bob", "sha256": sha256(data)}, data)
        h, payload = b.recv_until("file")
        self.assertEqual(h["name"], "blob.bin")
        self.assertEqual(payload, data)
        self.assertEqual(sha256(payload), h["sha256"])

    def test_leave_notice(self):
        a, b = self.connect("alice"), self.connect("bob")
        b.send({"type": "quit"})
        h, _ = a.recv_until("system")
        while "left" not in h["text"]:
            h, _ = a.recv_until("system")
        self.assertIn("bob left", h["text"])


if __name__ == "__main__":
    unittest.main()
