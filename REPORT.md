# Final Project Report: LAN Chat & File Transfer over TCP

**Author:** [Your name]  ·  **Course:** Computer Networks, Fall 2026  ·  **Date:** December 2026
**Repository:** https://github.com/NedvedO/lan-chat-tcp

---

## 1. Explanation of the Project

### Overview

This project implements a multi-user chat and file-sharing system that runs over a local
area network. One computer runs a **server**; any number of **clients** on the same network
connect to it over **TCP**. Users can broadcast messages to everyone, send private
messages to one user, see who is online, and send files to everyone or to a single person.
Every transferred file is checked with a **SHA-256** hash [9] so the receiver can prove it
arrived unchanged.

The application is written in Python using only the standard library's socket interface,
with no messaging frameworks, so every networking decision is visible in the code: how
connections are opened and closed, how messages are separated on a byte stream, how one
server serves many clients at once, and how binary data is carried alongside text.
The traffic was captured with Wireshark to connect the code to what actually crosses
the network.

### Relevance to computer networks

The project exercises several core topics from the course:

- **Transport layer:** TCP connection setup (3-way handshake), reliable in-order delivery,
  segmentation of large transfers, and connection teardown (FIN/ACK) [1], [2].
- **Application-layer protocol design:** TCP delivers a *stream of bytes* with no message
  boundaries, so the application must define its own framing. This project uses a
  4-byte length prefix followed by a JSON header [10] and an optional binary payload.
- **Client–server architecture and concurrency:** one listening socket, one connected
  socket per client, and a thread per connection.
- **Addressing:** IP addresses, ports, the difference between binding to `0.0.0.0` and
  `127.0.0.1`, and OS-assigned ephemeral client ports.
- **Data integrity:** end-to-end verification with a cryptographic hash, on top of TCP's
  own checksum.

### Motivation

Chat and file sharing are among the most common things people do on a network, and
applications like Slack, Discord, and AirDrop rely on the same building blocks. Building it from
raw sockets shows what those products have to solve underneath: framing, concurrency,
and reliability.

There are also practical uses for a small self-hosted tool like this:

- **Sharing files on a LAN without the internet or a cloud account.** Traffic never leaves the
  local network, which helps with privacy, speed on large files, and places with limited
  or no internet access (labs, field sites, events).
- **Offline team communication** on an isolated network, such as a classroom lab or a
  network that is deliberately cut off from the internet.
- **Teaching and debugging:** because the protocol is plain JSON, its packets are
  human-readable in Wireshark, which makes it a clear example of how an application
  protocol rides on top of TCP.

---

## 2. Breakdown of the Implementation

### Network topology

![Network topology](docs/topology.png)

| Device | Role | IP address | Software |
|---|---|---|---|
| Home Wi-Fi router | Default gateway, DHCP server, layer-2 switching between Wi-Fi clients, NAT to the internet | 192.168.1.1 | Router firmware |
| Machine A (Windows 11 laptop) | Chat **server** + one client + packet capture | 192.168.1.216 (DHCP) | Python 3.13, Wireshark |
| Machine B | Remote chat client(s) | 192.168.1.x (DHCP) | Python 3.10+ |

All hosts are on the same **192.168.1.0/24** subnet, so traffic between them is delivered
directly over the LAN through the router/access point; no routing to another network is
needed. The internet connection is not used by the application.
*(Update the addresses to match your network; the server prints its LAN address on startup.)*

### Configuration details

| Setting | Value | Why |
|---|---|---|
| Transport | TCP (`SOCK_STREAM`) | Chat messages and files must arrive complete and in order |
| Server bind address | `0.0.0.0` | Accept connections on every interface (Wi-Fi and loopback) |
| Server port | `5050` (configurable with `--port`) | Unprivileged port, not used by common services |
| Client source ports | Ephemeral, chosen by the OS | Each client connection is a unique 4-tuple (src IP, src port, dst IP, dst port) |
| `SO_REUSEADDR` | Enabled on the server | Lets the server restart immediately without waiting for old connections in `TIME_WAIT` |
| Firewall | Windows Defender inbound rule for Python on **Private** networks | Without it, Machine B's SYN is dropped and the connection times out |
| Max header / file size | 64 KB / 50 MB | Protects the server from malformed or oversized frames |

### Application protocol

Because TCP has no message boundaries, a single `recv()` may return half a message or
two messages joined together. Every message is therefore sent as a **frame**:

```
+--------------------------+-----------------------+------------------------------+
| 4 bytes                  | N bytes               | M bytes (only if size > 0)   |
| header length N          | JSON header, UTF-8    | raw binary payload           |
| unsigned int, big-endian | {"type": ..., ...}    | M = header["size"]           |
+--------------------------+-----------------------+------------------------------+
```

The receiver reads exactly 4 bytes, then exactly N bytes, then exactly `size` bytes,
looping on `recv()` until each part is complete (`recv_exact` in `protocol.py`). Network
byte order (big-endian) is used for the length, following the usual convention for
binary network fields [3], [5]. File contents are sent as raw bytes after the header rather
than base64-encoded inside the JSON, which avoids about 33% size overhead.

| Type | Direction | Fields | Meaning |
|---|---|---|---|
| `hello` | client → server | `nick` | Register a nickname (must be first message) |
| `welcome` | server → client | `nick`, `users` | Registration accepted |
| `chat` | both | `text`, (`from`) | Public message |
| `dm` | both | `to`/`from`, `text` | Private message |
| `list` / `users` | client → server / reply | `users` | Who is online |
| `file` | both | `name`, `sha256`, `size`, optional `to`, (`from`) | File transfer; payload follows header |
| `system` / `error` | server → client | `text` | Notices (joins, leaves) and errors |
| `quit` | client → server | none | Graceful disconnect |

### Communication flow

![Communication flow](docs/message-flow.png)

1. **Connection:** the client calls `connect()`; the operating systems perform the TCP
   3-way handshake (SYN, SYN-ACK, ACK). The server's `accept()` returns a new socket for
   that client and starts a dedicated thread for it.
2. **Registration:** the client sends `hello`. The server checks the nickname is unique,
   replies `welcome` with the online list, and tells everyone else the user joined.
3. **Chat:** a `chat` frame goes to the server, which adds the sender's name and relays it
   to every other client. Private `dm` frames are relayed to only one socket.
4. **File transfer:** the sender reads the file, computes its SHA-256, and sends one `file`
   frame whose payload is the file bytes. TCP splits the payload into many segments
   (limited by the path MTU, about 1,460 bytes of data per segment on Ethernet/Wi-Fi), and
   the receiving TCP reassembles them in order. The server forwards the frame; the receiving client
   recomputes the hash, compares it, and saves the file under `downloads/<nick>/`.
5. **Disconnect:** the client sends `quit`, the server closes its side first (FIN), and the
   client waits for that before closing, so the connection ends with a clean FIN/ACK
   exchange instead of a reset (RST).

**Concurrency:** the server uses one thread per client. Two users can trigger sends to the
same third user at the same moment, which would interleave the bytes of two frames on one
socket and corrupt the stream, so each client connection has a **send lock** that makes
each frame's `sendall()` atomic. The shared user table is protected by its own lock.

**Robustness:** clients that disconnect suddenly, send invalid JSON, or claim a huge size
are dropped without affecting other users. Received filenames go through
`os.path.basename()` so a malicious sender cannot write outside the download folder
(e.g. a name like `../../evil.exe`).

### Tools and technologies

| Tool | Use |
|---|---|
| Python 3.13 (`socket`, `threading`, `struct`, `json`, `hashlib`) | Implementation [3]–[7] |
| Wireshark 4.x with Npcap | Packet capture and protocol analysis [8] |
| `unittest` | Automated end-to-end tests over real sockets |
| Git / GitHub | Version control and code hosting |
| Home Wi-Fi router | Physical LAN, DHCP |

---

## 3. Demonstration

**Repository:** https://github.com/NedvedO/lan-chat-tcp. The README explains setup and every command.
**Video:** [link, optional]

### Automated tests

`python -m unittest -v test_chat.py` starts a real server on a free port and runs six
end-to-end tests: welcome and join notices, duplicate-nickname rejection, broadcast to
multiple clients, private messages (including to a non-existent user), a **3 MB random
binary file** transferred and compared byte-for-byte and by SHA-256, and leave notices.
All six pass.

`[Screenshot 1: terminal showing the 6 tests passing]`

### Live demo across two machines

`[Screenshot 2: server terminal on Machine A showing "listening on port 5050 (LAN address ...)" and the connection log]`

Example server log from a session:

```
00:46:58  listening on port 5099 (LAN address 192.168.1.216)
00:46:59  TCP connection from 127.0.0.1:55108
00:46:59  127.0.0.1:55108 registered as bob
00:47:00  TCP connection from 127.0.0.1:55109
00:47:00  127.0.0.1:55109 registered as alice
00:47:00  chat  alice -> all: hi bob
00:47:00  dm    alice -> bob
00:47:00  file  alice -> bob: hello.txt (61 bytes)
```

`[Screenshot 3: two or three client windows side by side: public chat, a /msg, and /list]`

### Sample data: file transfer

The file `sample_data/hello.txt` (61 bytes) was sent from alice to bob. Bob's client
reported:

```
* received hello.txt (61 bytes) from alice -> downloads\bob\hello.txt  [SHA-256 verified]
```

`[Screenshot 4: a larger file (e.g. an image or PDF) sent between machines, with "SHA-256 verified" and the file opened on the receiving machine]`

### Packet capture (Wireshark)

Capture filter/display filter: `tcp.port == 5050`.

`[Screenshot 5: the SYN / SYN-ACK / ACK handshake when a client connects]`
`[Screenshot 6: Follow → TCP Stream showing the JSON headers in plain text, e.g. {"type": "chat", "text": "hi bob"}]`
`[Screenshot 7: a file transfer split across many TCP segments, with ACKs flowing back]`
`[Screenshot 8: FIN/ACK teardown after /quit]`

**Observations:**
- The 4-byte length prefix is visible before every JSON header in the packet bytes.
- A large file is carried in many full-size segments; the receiving application still
  sees one complete frame because `recv_exact` reassembles it.
- Chat text is readable by anyone capturing on the network, which motivates the
  encryption improvement below.

### Limitations and future work

- **No encryption:** messages and files are sent in clear text. Wrapping the sockets with
  TLS (Python's `ssl` module) would protect confidentiality and authenticate the server.
- **No authentication:** anyone on the LAN who knows the IP and port can join.
- **Whole file in memory:** files are read entirely before sending (capped at 50 MB);
  streaming in chunks would support arbitrarily large files.
- **Server discovery:** clients must be told the server's IP. A UDP broadcast "discovery"
  message could let clients find the server automatically.

---

## 4. Citations (IEEE)

[1] J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach*, 8th ed. Hoboken, NJ, USA: Pearson, 2021.

[2] W. Eddy, Ed., "Transmission Control Protocol (TCP)," IETF, RFC 9293, Aug. 2022. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9293

[3] Python Software Foundation, "socket: Low-level networking interface," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/library/socket.html (accessed Dec. 6, 2026).

[4] G. McMillan, "Socket Programming HOWTO," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/howto/sockets.html (accessed Dec. 6, 2026).

[5] Python Software Foundation, "struct: Interpret bytes as packed binary data," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/library/struct.html (accessed Dec. 6, 2026).

[6] Python Software Foundation, "threading: Thread-based parallelism," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/library/threading.html (accessed Dec. 6, 2026).

[7] Python Software Foundation, "hashlib: Secure hashes and message digests," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/library/hashlib.html (accessed Dec. 6, 2026).

[8] Wireshark Foundation, "Wireshark User's Guide." [Online]. Available: https://www.wireshark.org/docs/wsug_html_chunked/ (accessed Dec. 6, 2026).

[9] National Institute of Standards and Technology, "Secure Hash Standard (SHS)," FIPS PUB 180-4, Aug. 2015.

[10] T. Bray, Ed., "The JavaScript Object Notation (JSON) Data Interchange Format," IETF, RFC 8259, Dec. 2017. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8259
