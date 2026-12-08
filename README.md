# EtherChat: Chat over Raw Ethernet Frames (Layer 2 only)

A peer-to-peer chat that runs directly on Ethernet frames, with **no IP addresses,
no TCP and no UDP**. Nodes address each other only by MAC address, using a custom
message format inside frames with EtherType `0x88B5` (IEEE 802 "local experimental").

Features:
- **Discovery** by broadcasting `HELLO` to `ff:ff:ff:ff:ff:ff`; peers learn
  nickname → MAC from the frames' source addresses (the same idea as ARP).
- **Reliable private messages** with sequence numbers, ACKs, timeout and
  retransmission (stop-and-wait), plus duplicate detection.
- **Broadcast messages** to everyone on the segment.
- **CRC-32** on every message so corrupted frames are discarded.
- `--verbose` prints every frame (MACs, type, sequence number); `--drop 0.3`
  simulates 30% frame loss to show retransmission working.

Built with Python 3 and [Scapy](https://scapy.net/); tested between a Windows 11 host
and a CachyOS Linux VM in VirtualBox.

## Files

| File | Purpose |
|---|---|
| `ethproto.py` | Message format inside the Ethernet payload: encode/decode, CRC-32 |
| `node.py` | Protocol logic: discovery, ACK/retransmit, duplicates, broadcast |
| `ethchat.py` | Command-line chat; sends/captures raw frames with Scapy |
| `test_ethchat.py` | 14 tests, including a simulated lossy Ethernet segment |
| `docs/` | Topology, frame-format and message-flow diagrams |

## Setup

### 1. Give the VM a host-only network adapter

The host-only network is a virtual Ethernet segment shared by Windows and the VM.
(Bridging over Wi-Fi does not work for this: VirtualBox rewrites MAC addresses on
wireless bridges.)

With the VM **powered off**, in VirtualBox: *Settings → Network → Adapter 2 →
Enable*, *Attached to: Host-only Adapter*, *Name: VirtualBox Host-Only Ethernet Adapter*.
Keep Adapter 1 as NAT so the VM still has internet for installing packages.

Or from PowerShell:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm CachyOS --nic2 hostonly --hostonlyadapter2 "VirtualBox Host-Only Ethernet Adapter"
```

### 2. Windows host

Requires [Npcap](https://npcap.com/) (installed with Wireshark) and Python 3.10+.

```powershell
pip install scapy
python ethchat.py --list
python ethchat.py --iface "VirtualBox Host-Only Ethernet Adapter" --nick win --verbose
```

### 3. Linux VM (CachyOS / Arch)

```bash
sudo pacman -S --needed python-scapy git
git clone https://github.com/NedvedO/lan-chat-tcp.git && cd lan-chat-tcp
ip -br link                      # find the host-only NIC (e.g. enp0s8)
sudo ip link set enp0s8 up
sudo python3 ethchat.py --iface enp0s8 --nick vm --verbose
```

Raw sockets need root on Linux, hence `sudo`.

## Commands

| Command | Effect |
|---|---|
| `hello` | Broadcast to everyone (or to the `/to` target) |
| `/msg vm hi` | Reliable private message (ACK + retransmit) |
| `/all hi` | Broadcast to `ff:ff:ff:ff:ff:ff` |
| `/to vm` / `/to all` | Set where plain text goes |
| `/hello` | Re-run discovery |
| `/peers` | Show nickname → MAC table |
| `/stats` | Frames sent/received, retransmits, duplicates, corrupt, dropped |
| `/quit` | Broadcast `BYE` and exit |

## Tests

```powershell
python -m unittest -v test_ethchat.py
```

The tests run the protocol over a simulated Ethernet segment and cover encoding,
Ethernet padding, CRC corruption detection, discovery, unicast vs. broadcast delivery,
lost frames, lost ACKs (duplicate suppression), giving up on a dead peer, and 40% random loss.

## Seeing it in Wireshark

Capture on **VirtualBox Host-Only Ethernet Adapter** with display filter
`eth.type == 0x88b5`. Each frame shows only an Ethernet II header (destination MAC,
source MAC, type `0x88b5`) followed by the EtherChat bytes. There is no IP layer.
The message text is visible in the hex dump.

## Frame format

```
Ethernet:  | dst MAC 6 | src MAC 6 | EtherType 0x88B5 | payload 46-1500 | FCS 4 |
Payload:   | "EC" 2 | ver 1 | type 1 | seq 2 | nick_len 1 | data_len 2 | nick | text | CRC-32 4 |
```

Types: 1 HELLO, 2 HELLO_REPLY, 3 CHAT, 4 BCAST, 5 ACK, 6 BYE. See `ethproto.py`.
