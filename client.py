"""Command-line chat client.

Usage:
    python client.py --nick alice                      # server on this machine
    python client.py --nick bob --host 192.168.1.20    # server on another machine

Commands once connected:
    <text>                 send a message to everyone
    /msg <user> <text>     private message
    /send <path> [user]    send a file to everyone, or to one user
    /list                  who is online
    /help                  show commands
    /quit                  disconnect
"""

import argparse
import os
import socket
import sys
import threading

from protocol import DEFAULT_PORT, MAX_FILE_BYTES, ProtocolError, recv_msg, send_msg, sha256

HELP = __doc__.split("Commands once connected:")[1]
quitting = threading.Event()   # set when the user typed /quit


def unique_path(folder: str, name: str) -> str:
    """Pick a save path that does not overwrite an existing file."""
    base, ext = os.path.splitext(name)
    path, n = os.path.join(folder, name), 1
    while os.path.exists(path):
        path = os.path.join(folder, f"{base}({n}){ext}")
        n += 1
    return path


def receive_loop(sock: socket.socket, download_dir: str) -> None:
    """Runs in a background thread: print everything the server sends."""
    try:
        while True:
            header, payload = recv_msg(sock)
            kind = header["type"]
            if kind == "chat":
                print(f"[{header['from']}] {header['text']}")
            elif kind == "dm":
                print(f"[DM from {header['from']}] {header['text']}")
            elif kind == "system":
                print(f"* {header['text']}")
            elif kind == "users":
                print(f"* online: {', '.join(header['users'])}")
            elif kind == "error":
                print(f"! {header['text']}")
            elif kind == "file":
                # basename() stops a sender from writing outside download_dir
                name = os.path.basename(header.get("name", "file")) or "file"
                os.makedirs(download_dir, exist_ok=True)
                path = unique_path(download_dir, name)
                with open(path, "wb") as f:
                    f.write(payload)
                ok = sha256(payload) == header.get("sha256")
                status = "SHA-256 verified" if ok else "WARNING: checksum mismatch"
                print(f"* received {name} ({len(payload)} bytes) from {header['from']}"
                      f" -> {path}  [{status}]")
    except (ConnectionError, ProtocolError, OSError):
        if quitting.is_set():
            return          # normal /quit: the server closed after our "quit"
        print("* disconnected from server")
        os._exit(0)


def send_file(sock: socket.socket, path: str, to: str | None) -> None:
    if not os.path.isfile(path):
        print(f"! no such file: {path}")
        return
    if os.path.getsize(path) > MAX_FILE_BYTES:
        print(f"! file too large (limit {MAX_FILE_BYTES // (1024 * 1024)} MB)")
        return
    with open(path, "rb") as f:
        data = f.read()
    header = {"type": "file", "name": os.path.basename(path), "sha256": sha256(data)}
    if to:
        header["to"] = to
    send_msg(sock, header, data)


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP chat client")
    parser.add_argument("--host", default="127.0.0.1", help="server IP address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--nick", required=True, help="your nickname (no spaces)")
    args = parser.parse_args()

    try:
        sock = socket.create_connection((args.host, args.port), timeout=5)
    except OSError as exc:
        sys.exit(f"could not connect to {args.host}:{args.port}: {exc}")
    sock.settimeout(None)

    send_msg(sock, {"type": "hello", "nick": args.nick})
    header, _ = recv_msg(sock)
    if header["type"] != "welcome":
        sys.exit(f"server refused: {header.get('text')}")
    print(f"* connected to {args.host}:{args.port} as {args.nick}")
    print(f"* online: {', '.join(header['users'])}   (type /help for commands)")

    download_dir = os.path.join("downloads", args.nick)
    receiver = threading.Thread(target=receive_loop, args=(sock, download_dir), daemon=True)
    receiver.start()

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line == "/help":
                print(HELP)
            elif line == "/list":
                send_msg(sock, {"type": "list"})
            elif line.startswith("/msg "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    print("! usage: /msg <user> <text>")
                else:
                    send_msg(sock, {"type": "dm", "to": parts[1], "text": parts[2]})
            elif line.startswith("/send "):
                parts = line.split(" ")
                # allow spaces in the path: if the whole thing is not a file,
                # treat the last word as the recipient's nickname
                path, to = " ".join(parts[1:]), None
                if len(parts) > 2 and not os.path.exists(path):
                    path, to = " ".join(parts[1:-1]), parts[-1]
                send_file(sock, path.strip('"'), to)
            elif line.startswith("/"):
                print("! unknown command, try /help")
            else:
                send_msg(sock, {"type": "chat", "text": line})
    except KeyboardInterrupt:
        pass
    # Graceful close: tell the server, then wait for it to close its side
    # first, so the connection ends with a clean FIN exchange (not a reset).
    quitting.set()
    try:
        send_msg(sock, {"type": "quit"})
        receiver.join(timeout=2)
    except OSError:
        pass
    sock.close()
    print("* bye")


if __name__ == "__main__":
    main()
