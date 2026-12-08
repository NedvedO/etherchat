# Final Project Report: EtherChat, Chat over Raw Ethernet Frames

**Author:** [Your name]  ·  **Course:** Computer Networks, Fall 2026  ·  **Date:** December 2026
**Repository:** https://github.com/NedvedO/lan-chat-tcp

---

## 1. Explanation of the Project

### Overview

EtherChat is a chat program that communicates using only **link-layer (Layer 2)
Ethernet frames**. It uses no IP addresses, no TCP and no UDP. Each message is placed
directly in the payload of an Ethernet II frame, addressed by **MAC address**, and
marked with EtherType **0x88B5**, a value IEEE 802 reserves for local experimental
protocols [3]. Because the operating system's network stack doesn't recognize that EtherType,
the program builds and captures frames itself with Scapy [5], [6], using Npcap on Windows [7]
and raw `AF_PACKET` sockets on Linux [11].

On top of raw frames, the project implements a small protocol of its own:

- **Discovery:** a node broadcasts `HELLO` to `ff:ff:ff:ff:ff:ff`; other nodes answer
  with a unicast `HELLO_REPLY`, and each side learns the other's nickname → MAC mapping
  from the frame's source address, the same idea ARP uses to map IP addresses to MACs [4].
- **Reliable private messages:** `CHAT` frames carry a sequence number; the receiver
  replies with `ACK`; the sender retransmits after a timeout. Duplicates caused by lost
  ACKs are recognized and dropped. This is the stop-and-wait reliable data transfer
  protocol (rdt 3.0) from the textbook, built by hand [1].
- **Broadcast messages** that every node on the segment receives.
- **Error detection** with a CRC-32 over each message.

The program ran between a Windows 11 laptop and a CachyOS Linux virtual machine
connected by a VirtualBox host-only network.

### Relevance to computer networks

Our lecture focused on the network, transport and application layers, where hosts are
identified by IP addresses and ports. This project works one layer below that, on the
link layer that actually carries those IP packets between neighboring devices:

- **Framing and addressing:** how an Ethernet II frame is laid out, what destination
  and source MACs mean, and how the **EtherType** field tells the receiver which protocol
  is inside (0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6; here 0x88B5) [2].
- **Unicast vs. broadcast:** a frame to `ff:ff:ff:ff:ff:ff` reaches every NIC on the
  segment; a unicast frame is accepted only by the NIC whose MAC matches.
- **Address discovery:** the HELLO exchange shows *why* something like ARP is needed.
  A sender can't deliver a frame until it knows the destination MAC.
- **Reliability is optional:** Ethernet makes a best effort and discards bad frames
  silently, so reliability has to be added on top. Normally TCP does that; here the
  application does it with sequence numbers, ACKs and timers.
- **Scope of a broadcast domain:** frames without an IP header can't be routed, so
  EtherChat only reaches machines on the same Layer-2 segment.

### Motivation

Most programmers never touch the link layer, because the OS hides it behind sockets.
Building a protocol directly on Ethernet shows what is happening underneath. It also isn't only
an academic exercise. Many real systems run directly on Ethernet without IP, for speed,
simplicity, or because they must work before IP is configured:

- **ARP** (0x0806) resolves IP addresses to MACs on every IPv4 network [4].
- **LLDP** (0x88CC) lets switches and phones discover their neighbors.
- **Industrial control networks** such as **EtherCAT** (0x88A4) and **PROFINET**
  (0x8892) skip IP to get predictable, low-latency control of machinery.
- **Precision Time Protocol** (IEEE 1588, 0x88F7) synchronizes clocks in data centers
  and power grids.
- **ATA over Ethernet** (0x88A2) and **Wake-on-LAN** (0x0842) carry storage commands
  or wake signals directly in frames.

The project also demonstrates a security point: **the link layer trusts everyone**.
Any program with raw-socket access can put any source MAC in a frame, and EtherChat
(like ARP) will believe it. During testing, a second process impersonated the VM with
a made-up MAC address and was accepted immediately. This is the weakness that ARP-spoofing
attacks exploit.

---

## 2. Breakdown of the Implementation

### Network topology

![Network topology](docs/topology.png)

| Device | Role | Layer-2 address | Software |
|---|---|---|---|
| Windows 11 laptop (host) | Chat node `win`; traffic capture | Host-only adapter MAC `0a:00:27:00:00:14` | Python 3.13, Scapy 2.8, Npcap, Wireshark |
| CachyOS Linux VM (guest) | Chat node `vm` | Adapter 2 MAC `08:00:27:xx:xx:xx` [fill in] | Python 3, Scapy (`python-scapy`) |
| VirtualBox host-only network | Virtual Ethernet segment (acts as a switch) connecting host and VM | n/a | VirtualBox 7 |

The VM has two virtual NICs. **Adapter 1 (NAT)** gives it internet access for installing
packages and cloning the repository; EtherChat doesn't use it. **Adapter 2 (Host-only)** is
attached to the same virtual segment as the host's *VirtualBox Host-Only Ethernet
Adapter*, so frames sent by either side reach the other directly [8]. VirtualBox's
host-only adapter does have an IPv4 address (192.168.56.1), but EtherChat never uses it.

A bridged Wi-Fi adapter wasn't used, because on wireless bridges VirtualBox
substitutes the host's MAC address for the guest's [8]. That would break MAC-based
addressing.

### Configuration details

| Setting | Value | Reason |
|---|---|---|
| EtherType | `0x88B5` | Reserved for local experiments by IEEE 802 [3]; can't collide with IPv4/ARP/IPv6 |
| Discovery / broadcast destination | `ff:ff:ff:ff:ff:ff` | Reaches every NIC on the segment |
| Private message destination | Peer's MAC, learned from discovery | Only that NIC accepts it |
| VM Adapter 2 | Host-only, *VirtualBox Host-Only Ethernet Adapter* | Shared Layer-2 segment with the host |
| Host interface (Scapy) | `"VirtualBox Host-Only Ethernet Adapter"` | Npcap name of the host side of that segment |
| VM interface | `enp0s8` (`sudo ip link set enp0s8 up`) | Second NIC in the guest; root needed for raw sockets |
| Retransmission timeout / max retries | 1 s / 4 | Stop-and-wait timer |
| Max message text | 1,467 bytes | 1,500-byte Ethernet payload − 9-byte header − 20-byte max nickname − 4-byte CRC |
| Capture filter | BPF `ether proto 0x88b5` | Kernel/Npcap hands the program only EtherChat frames |

Capturing is **promiscuous**, so the program would also see unicast frames meant for
other machines. To act like a real NIC, `ethchat.py` keeps only frames whose destination
is its own MAC or the broadcast address, and ignores frames it sent itself.

### Frame format

![EtherChat frame format](docs/frame-format.png)

The Ethernet header (14 bytes) is followed directly by the EtherChat message; there is
no IP or transport header. The 9-byte EtherChat header is big-endian:

| Field | Size | Meaning |
|---|---|---|
| magic | 2 | `"EC"`, rejects stray frames |
| version | 1 | `1` |
| type | 1 | 1 HELLO, 2 HELLO_REPLY, 3 CHAT, 4 BCAST, 5 ACK, 6 BYE |
| seq | 2 | Sequence number; an ACK carries the seq it acknowledges |
| nick_len, data_len | 1, 2 | Lengths of the two variable fields |
| nick, text | variable | UTF-8 |
| CRC-32 | 4 | Over all preceding message bytes [10] |

Ethernet requires at least 46 bytes of payload, so short frames (like ACKs) are padded
with zeros; the length fields let the receiver ignore the padding. The NIC also adds
Ethernet's own 4-byte FCS, but it checks and removes that in hardware, so applications
never see it. The CRC-32 inside the message provides end-to-end error detection that
the program can see and report.

### Communication flow

![Communication flow](docs/message-flow.png)

1. **Discovery.** On startup a node broadcasts `HELLO`. Every node that receives it
   records `nickname → source MAC` and replies with a unicast `HELLO_REPLY`, so both
   sides now know each other's MAC address.
2. **Private message (reliable).** `CHAT seq=n` is sent to the peer's MAC. The receiver
   verifies the CRC, sends `ACK seq=n`, and displays the text. If the sender sees no
   ACK within 1 second, it retransmits the same frame (up to 4 times). If the *ACK* was
   the frame that got lost, the receiver sees the same `(MAC, seq)` again, so it
   **re-ACKs without displaying it twice**.
3. **Broadcast message.** `BCAST` goes to `ff:ff:ff:ff:ff:ff`. It isn't acknowledged,
   like other link-layer broadcasts.
4. **Leaving.** `BYE` is broadcast; peers remove the node from their table.

### Code structure

| File | Responsibility |
|---|---|
| `ethproto.py` | Encode/decode the message format; CRC-32; size limits |
| `node.py` | Protocol state machine: peer table, sequence numbers, ACK/retransmit, duplicate detection, loss simulation |
| `ethchat.py` | Command-line interface; `ScapyLink` sends frames on a reused Layer-2 socket and captures them with an `AsyncSniffer` |
| `test_ethchat.py` | Unit and protocol tests over a simulated Ethernet segment |

Separating the protocol logic (`node.py`) from the frame I/O made it possible to test
lost frames, lost ACKs and corruption deterministically, without a network.

### Tools and technologies

| Tool | Use |
|---|---|
| Python 3.13 / 3.x | Implementation language |
| Scapy 2.8 | Building and sending Ethernet frames; capturing them [5], [6] |
| Npcap | Raw frame access on Windows [7] |
| Linux `AF_PACKET` sockets | Raw frame access in the VM (used by Scapy) [11] |
| Oracle VirtualBox 7 | VM and host-only virtual network [8] |
| CachyOS (Arch-based Linux) | Guest operating system |
| Wireshark | Verifying frames on the wire [9] |
| `unittest`, Git, GitHub | Testing and version control |

---

## 3. Demonstration

**Repository:** https://github.com/NedvedO/lan-chat-tcp. The README has setup
instructions for both machines.
**Video:** [link, optional]

### Automated tests

`python -m unittest -v test_ethchat.py` runs 14 tests: encoding round-trips (including
non-ASCII text), padding is ignored, a single flipped bit is caught by the CRC, foreign
payloads are rejected, size limits, discovery learns the right MACs, broadcast reaches
every node, a private message is seen only by its recipient and is ACKed, a lost
`CHAT` is retransmitted, a lost `ACK` leads to a duplicate that is suppressed, the
sender gives up on an unreachable peer, `BYE` removes a peer, and ten messages all
arrive in order despite 40% random frame loss.

`[Screenshot 1: terminal showing the 14 tests passing]`

### Live chat between the host and the VM

`[Screenshot 2: VirtualBox network settings for the VM, Adapter 2 = Host-only]`

`[Screenshot 3: side by side, the Windows terminal and the VM terminal running ethchat.py --verbose, showing discovery, a /msg in each direction with its ACK, and a broadcast]`

Example `--verbose` output from the Windows side (from a test run on the host-only
adapter; replace with your host↔VM run):

```
* EtherChat on VirtualBox Host-Only Ethernet Adapter  MAC 0a:00:27:00:00:14  EtherType 0x88B5  (no IP used)
  [tx] 0a:00:27:00:00:14 -> ff:ff:ff:ff:ff:ff  type=0x88B5 HELLO       seq=0     from=win
  [rx] 08:00:27:aa:bb:cc -> 0a:00:27:00:00:14  type=0x88B5 HELLO_REPLY seq=0     from=vmpeer
* discovered vmpeer at 08:00:27:aa:bb:cc
  [rx] 08:00:27:aa:bb:cc -> 0a:00:27:00:00:14  type=0x88B5 CHAT        seq=1     from=vmpeer "hello from the fake VM"
  [tx] 0a:00:27:00:00:14 -> 08:00:27:aa:bb:cc  type=0x88B5 ACK         seq=1     from=win
[DM vmpeer] hello from the fake VM
  [tx] 0a:00:27:00:00:14 -> 08:00:27:aa:bb:cc  type=0x88B5 CHAT        seq=1     from=win "hi back from windows"
  [rx] 08:00:27:aa:bb:cc -> 0a:00:27:00:00:14  type=0x88B5 ACK         seq=1     from=vmpeer
* delivered to vmpeer (ACK seq 1)
  [tx] 0a:00:27:00:00:14 -> ff:ff:ff:ff:ff:ff  type=0x88B5 BCAST       seq=2     from=win "broadcast test"
```

### Reliability under loss

Starting the VM side with `--drop 0.4` makes it discard 40% of incoming frames on
purpose. Private messages from Windows still arrive exactly once; the sender's output
shows `no ACK for seq n, retransmitting (1/4)` followed by `delivered`, and `/stats`
on the VM shows the dropped and duplicate counters.

`[Screenshot 4: --drop demo showing retransmissions, successful delivery, and /stats]`

### Packet capture (Wireshark)

Capture on *VirtualBox Host-Only Ethernet Adapter*, display filter `eth.type == 0x88b5`.

`[Screenshot 5: packet list showing HELLO (dst ff:ff:ff:ff:ff:ff), HELLO_REPLY, CHAT and ACK frames]`

`[Screenshot 6: one CHAT frame expanded: Ethernet II header only (dst, src, type 0x88b5), no IPv4/TCP layer, and the message text visible in the hex dump after the "EC" magic bytes]`

**Observations:**
- Wireshark shows only the Ethernet II layer followed by raw data. There is no
  Internet Protocol layer, confirming the chat runs purely at Layer 2.
- HELLO, BCAST and BYE use the broadcast destination; CHAT, ACK and HELLO_REPLY use the
  peer's unicast MAC.
- ACK frames are padded up to Ethernet's minimum payload size.
- The text is readable to anyone on the segment, and source MACs are not
  authenticated. Both are limitations of the link layer.

### Limitations and future work

- **Not routable:** frames stay inside one broadcast domain. That is the nature of Layer 2.
- **No security:** no encryption or authentication; source MACs can be forged.
  Message authentication (e.g. an HMAC with a shared key) would prevent impersonation.
- **Stop-and-wait** sends one private message at a time; a sliding window
  (Go-Back-N or Selective Repeat) would improve throughput [1].
- **No fragmentation:** messages are limited to one frame (1,467 bytes of text).
- **VLANs:** adding 802.1Q tags would let the same chat demonstrate VLAN isolation.

---

## 4. Citations (IEEE)

[1] J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach*, 8th ed. Hoboken, NJ, USA: Pearson, 2021.

[2] *IEEE Standard for Ethernet*, IEEE Std 802.3-2022, 2022.

[3] *IEEE Standard for Local and Metropolitan Area Networks: Overview and Architecture*, IEEE Std 802-2014, 2014.

[4] D. C. Plummer, "An Ethernet Address Resolution Protocol," IETF, RFC 826, Nov. 1982. [Online]. Available: https://www.rfc-editor.org/rfc/rfc826

[5] Scapy community, "Scapy documentation." [Online]. Available: https://scapy.readthedocs.io/ (accessed Dec. 7, 2026).

[6] freeCodeCamp, "How to use Scapy: Python networking tool explained," freeCodeCamp.org. [Online]. Available: https://www.freecodecamp.org/news/how-to-use-scapy-python-networking/ (accessed Dec. 7, 2026).

[7] Nmap Project, "Npcap Reference Guide." [Online]. Available: https://npcap.com/guide/ (accessed Dec. 7, 2026).

[8] Oracle, "Oracle VirtualBox User Guide: Virtual Networking." [Online]. Available: https://www.virtualbox.org/manual/ (accessed Dec. 7, 2026).

[9] Wireshark Foundation, "Wireshark User's Guide." [Online]. Available: https://www.wireshark.org/docs/wsug_html_chunked/ (accessed Dec. 7, 2026).

[10] Python Software Foundation, "zlib: Compression compatible with gzip," *Python 3.13 Documentation*. [Online]. Available: https://docs.python.org/3/library/zlib.html (accessed Dec. 7, 2026).

[11] "packet(7): Packet interface on device level," *Linux Programmer's Manual*. [Online]. Available: https://man7.org/linux/man-pages/man7/packet.7.html (accessed Dec. 7, 2026).
