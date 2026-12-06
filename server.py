"""Multi-client TCP chat and file-transfer server.

Usage:
    python server.py                 # listen on all interfaces, port 5050
    python server.py --port 6000
"""

import argparse
import logging
import socket
import threading
from dataclasses import dataclass, field

from protocol import DEFAULT_PORT, ProtocolError, recv_msg, send_msg

log = logging.getLogger("server")


@dataclass
class Client:
    nick: str
    sock: socket.socket
    addr: tuple
    # Several threads may send to the same client at once (e.g. two people
    # chatting at the same time). The lock keeps frames from interleaving.
    send_lock: threading.Lock = field(default_factory=threading.Lock)

    def send(self, header: dict, payload: bytes = b"") -> None:
        with self.send_lock:
            send_msg(self.sock, header, payload)


def local_ip() -> str:
    """Best guess at this machine's LAN address (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class ChatServer:
    def __init__(self, host: str = "0.0.0.0", port: int = DEFAULT_PORT):
        self.clients: dict[str, Client] = {}
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]   # real port if 0 was passed
        self.running = False

    # ---- lifecycle -------------------------------------------------------
    def serve_forever(self) -> None:
        self.sock.listen()
        self.running = True
        log.info("listening on port %d (LAN address %s)", self.port, local_ip())
        while self.running:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                break  # socket closed by shutdown()
            log.info("TCP connection from %s:%d", *addr)
            threading.Thread(target=self.handle, args=(conn, addr), daemon=True).start()

    def shutdown(self) -> None:
        self.running = False
        self.sock.close()
        with self.lock:
            for c in self.clients.values():
                c.sock.close()

    # ---- helpers ---------------------------------------------------------
    def broadcast(self, header: dict, payload: bytes = b"", exclude: str | None = None) -> None:
        with self.lock:
            targets = [c for n, c in self.clients.items() if n != exclude]
        for c in targets:
            try:
                c.send(header, payload)
            except OSError:
                pass  # that client's own thread will clean it up

    def get(self, nick: str) -> Client | None:
        with self.lock:
            return self.clients.get(nick)

    # ---- per-connection thread ------------------------------------------
    def handle(self, conn: socket.socket, addr: tuple) -> None:
        client = None
        try:
            client = self.register(conn, addr)
            if client is None:
                return
            while True:
                header, payload = recv_msg(conn)
                if header["type"] == "quit":
                    break
                self.dispatch(client, header, payload)
        except (ConnectionError, ProtocolError, OSError) as exc:
            log.info("%s:%d dropped (%s)", *addr, exc)
        finally:
            if client:
                with self.lock:
                    self.clients.pop(client.nick, None)
                log.info("%s left", client.nick)
                self.broadcast({"type": "system", "text": f"{client.nick} left the chat"})
            conn.close()

    def register(self, conn: socket.socket, addr: tuple) -> Client | None:
        header, _ = recv_msg(conn)
        nick = str(header.get("nick", "")).strip()
        if header["type"] != "hello" or not nick or " " in nick or len(nick) > 20:
            send_msg(conn, {"type": "error", "text": "send hello with a nickname (no spaces, max 20 chars)"})
            return None
        with self.lock:
            if nick in self.clients:
                taken = True
            else:
                taken = False
                client = Client(nick, conn, addr)
                self.clients[nick] = client
                online = sorted(self.clients)
        if taken:
            send_msg(conn, {"type": "error", "text": f"nickname '{nick}' is taken"})
            return None
        log.info("%s:%d registered as %s", addr[0], addr[1], nick)
        client.send({"type": "welcome", "nick": nick, "users": online})
        self.broadcast({"type": "system", "text": f"{nick} joined the chat"}, exclude=nick)
        return client

    def dispatch(self, client: Client, header: dict, payload: bytes) -> None:
        kind = header["type"]

        if kind == "chat":
            text = str(header.get("text", ""))
            log.info("chat  %s -> all: %s", client.nick, text)
            self.broadcast({"type": "chat", "from": client.nick, "text": text}, exclude=client.nick)

        elif kind == "dm":
            target = self.get(str(header.get("to", "")))
            if not target:
                client.send({"type": "error", "text": f"no user '{header.get('to')}'"})
                return
            log.info("dm    %s -> %s", client.nick, target.nick)
            target.send({"type": "dm", "from": client.nick, "text": str(header.get("text", ""))})

        elif kind == "list":
            with self.lock:
                users = sorted(self.clients)
            client.send({"type": "users", "users": users})

        elif kind == "file":
            fwd = {
                "type": "file",
                "from": client.nick,
                "name": str(header.get("name", "file")),
                "sha256": header.get("sha256", ""),
            }
            to = header.get("to")
            log.info("file  %s -> %s: %s (%d bytes)",
                     client.nick, to or "all", fwd["name"], len(payload))
            if to:
                target = self.get(str(to))
                if not target:
                    client.send({"type": "error", "text": f"no user '{to}'"})
                    return
                target.send(fwd, payload)
            else:
                self.broadcast(fwd, payload, exclude=client.nick)
            client.send({"type": "system", "text": f"sent {fwd['name']} ({len(payload)} bytes)"})

        else:
            client.send({"type": "error", "text": f"unknown message type '{kind}'"})


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP chat server")
    parser.add_argument("--host", default="0.0.0.0", help="interface to bind (default: all)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(message)s", datefmt="%H:%M:%S")
    server = ChatServer(args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("shutting down")
        server.shutdown()


if __name__ == "__main__":
    main()
