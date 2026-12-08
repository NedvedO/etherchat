"""EtherChat: chat over raw Ethernet frames (Layer 2 only, no IP).

Usage:
    python ethchat.py --list                                   # show interfaces
    python ethchat.py --iface "VirtualBox Host-Only Ethernet Adapter" --nick win
    sudo python3 ethchat.py --iface enp0s8 --nick vm           # Linux needs root

Options:
    --verbose      print every frame sent/received (MACs, type, seq)
    --drop 0.3     randomly drop 30% of incoming frames to demo retransmission

Commands:
    <text>               send to the current target (see /to), else broadcast
    /all <text>          broadcast to everyone (ff:ff:ff:ff:ff:ff, no ACK)
    /msg <nick> <text>   reliable private message (ACK + retransmit)
    /to <nick>|all       set the default target for plain text
    /hello               broadcast discovery
    /peers               show discovered peers (nickname -> MAC)
    /stats               frame counters
    /help                show commands
    /quit                say BYE and exit
"""

import argparse
import sys
import threading

from ethproto import BROADCAST, ETHERTYPE, MAX_NICK, Message
from node import ChatNode

HELP = __doc__.split("Commands:")[1]
print_lock = threading.Lock()


def say(text: str) -> None:
    with print_lock:
        print(text, flush=True)


class ScapyLink:
    """Sends and captures raw Ethernet frames through Scapy (Npcap on Windows)."""

    def __init__(self, iface: str):
        from scapy.all import conf, get_if_hwaddr
        self.iface = iface
        self.mac = get_if_hwaddr(iface).lower()
        self.sock = conf.L2socket(iface=iface)   # one socket, reused for every send

    def send(self, dst: str, payload: bytes) -> None:
        from scapy.all import Ether, Raw
        self.sock.send(Ether(dst=dst, src=self.mac, type=ETHERTYPE) / Raw(payload))

    def start(self, callback) -> None:
        from scapy.all import AsyncSniffer, Ether

        def on_packet(pkt):
            if Ether not in pkt or pkt[Ether].type != ETHERTYPE:
                return
            # Capture is promiscuous, so do what a NIC normally does in
            # hardware: keep only frames addressed to us or to broadcast.
            if pkt[Ether].dst.lower() not in (self.mac, BROADCAST):
                return
            callback(pkt[Ether].src, bytes(pkt[Ether].payload))

        self.sniffer = AsyncSniffer(iface=self.iface, filter=f"ether proto {ETHERTYPE:#06x}",
                                    prn=on_packet, store=False)
        self.sniffer.start()

    def stop(self) -> None:
        self.sniffer.stop()
        self.sock.close()


def show_frame(direction: str, src: str, dst: str, msg: Message) -> None:
    extra = f' "{msg.text}"' if msg.text else ""
    say(f"  [{direction}] {src} -> {dst}  type=0x{ETHERTYPE:04X} {msg.type_name:<11}"
        f" seq={msg.seq:<5} from={msg.nick}{extra}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Chat over raw Ethernet frames")
    parser.add_argument("--iface", help="network interface name")
    parser.add_argument("--nick", help=f"your nickname (max {MAX_NICK} bytes, no spaces)")
    parser.add_argument("--list", action="store_true", help="list interfaces and exit")
    parser.add_argument("--verbose", action="store_true", help="print every frame")
    parser.add_argument("--drop", type=float, default=0.0, help="simulated loss rate 0-1")
    args = parser.parse_args()

    if args.list:
        from scapy.all import conf
        print(conf.ifaces)
        return
    if not args.iface or not args.nick or " " in args.nick:
        parser.error("--iface and --nick (no spaces) are required; use --list to see interfaces")

    try:
        link = ScapyLink(args.iface)
    except Exception as exc:  # bad interface name, no Npcap, not root...
        sys.exit(f"cannot open interface '{args.iface}': {exc}")

    node = ChatNode(
        link.mac, args.nick, link.send,
        on_message=lambda nick, text, private: say(f"[{'DM ' if private else ''}{nick}] {text}"),
        on_info=lambda text: say(f"* {text}"),
        on_frame=show_frame if args.verbose else None,
        drop_rate=args.drop,
    )
    link.start(node.handle)
    say(f"* EtherChat on {args.iface}  MAC {link.mac}  EtherType 0x{ETHERTYPE:04X}  (no IP used)")
    say("* type /help for commands")
    node.announce()

    target = None   # None = broadcast
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            if cmd == "/quit":
                break
            elif cmd == "/help":
                say(HELP)
            elif cmd == "/hello":
                node.announce()
            elif cmd == "/peers":
                if node.peers:
                    for nick, mac in sorted(node.peers.items()):
                        say(f"* {nick:<12} {mac}")
                else:
                    say("* no peers yet (try /hello)")
            elif cmd == "/stats":
                say("* " + ", ".join(f"{k}={v}" for k, v in node.stats.items()))
            elif cmd == "/to":
                target = None if rest in ("", "all") else rest
                say(f"* plain text now goes to {target or 'everyone (broadcast)'}")
            elif cmd == "/all":
                node.broadcast(rest)
            elif cmd == "/msg":
                nick, _, text = rest.partition(" ")
                if nick and text:
                    node.send_private(nick, text)
                else:
                    say("* usage: /msg <nick> <text>")
            elif cmd.startswith("/"):
                say("* unknown command, try /help")
            elif target:
                node.send_private(target, line)
            else:
                node.broadcast(line)
    except KeyboardInterrupt:
        pass
    node.leave()
    link.stop()
    say("* bye")


if __name__ == "__main__":
    main()
