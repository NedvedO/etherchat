# LAN Chat & File Transfer over TCP

A multi-client chat and file-sharing application built directly on TCP sockets in
Python, using a custom length-prefixed application-layer protocol. One machine runs
the server; any number of clients on the same network connect to it to chat
publicly, send private messages, and transfer files whose integrity is verified
with SHA-256.

No third-party packages: Python 3.10+ standard library only.

## Files

| File | Purpose |
|---|---|
| `protocol.py` | Frame format (4-byte length + JSON header + raw payload), send/receive helpers |
| `server.py` | Threaded TCP server: one thread per client, relays chat, DMs and files |
| `client.py` | Command-line client with a background receive thread |
| `test_chat.py` | End-to-end tests against a real server socket |
| `sample_data/` | Sample files to transfer in the demo |
| `docs/` | Topology and message-flow diagrams |

## Running it

### 1. Start the server (machine A)

```powershell
python server.py
```

It prints the machine's LAN address, e.g. `listening on port 5050 (LAN address 192.168.1.216)`.
On Windows, the first run shows a **Windows Defender Firewall** prompt: allow it on
**Private networks** or other machines can't connect.

### 2. Connect clients

On the same machine:

```powershell
python client.py --nick alice
```

From another machine on the same Wi-Fi (copy the folder over first), using the
address the server printed:

```powershell
python client.py --nick bob --host 192.168.1.216
```

### 3. Commands

| Command | Effect |
|---|---|
| `hello everyone` | Broadcast to all users |
| `/msg bob hi` | Private message to `bob` |
| `/send sample_data/hello.txt` | Send a file to everyone |
| `/send sample_data/hello.txt bob` | Send a file to `bob` only |
| `/list` | Show who is online |
| `/quit` | Disconnect |

Received files are saved to `downloads/<your-nick>/` and the client reports whether
the SHA-256 checksum matched.

## Running the tests

```powershell
python -m unittest -v test_chat.py
```

The tests start a real server on a free port and check welcome/join, duplicate
nicknames, broadcast, private messages, a 3 MB file transfer with byte-for-byte and
checksum comparison, and leave notices.

## Capturing traffic with Wireshark

- **Two machines:** capture on your Wi-Fi interface with display filter `tcp.port == 5050`.
- **One machine:** capture on the **Adapter for loopback traffic capture** (Npcap) interface.

Things to look for: the SYN / SYN-ACK / ACK handshake when a client connects, the
4-byte length prefix followed by readable JSON in each packet's payload
(right-click → Follow → TCP Stream), a file split across many TCP segments, and the
FIN/ACK exchange on `/quit`.

## Protocol

Each message is one frame:

```
| 4 bytes: header length N (big-endian) | N bytes: JSON header | header["size"] bytes: payload |
```

Message types: `hello`, `welcome`, `chat`, `dm`, `list`, `users`, `file`, `system`,
`error`, `quit`. See `protocol.py` for details.
