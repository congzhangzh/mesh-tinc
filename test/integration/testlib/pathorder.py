"""Shared parts of the PathOrder tests: a sender behind an fd device, dump fields, a pair."""

import array
import os
import re
import select
import socket
import struct
import subprocess as subp
import tempfile
import threading
import time
import typing as T

from . import cmd
from .capture import Capture
from .pin import TIMERS, ipv4_packet, wait_for, wait_script
from .proc import Tinc
from .test import Test

STATUS_UDP_CONFIRMED = 0x80

INIT = TIMERS + """
    set PingTimeout 3
"""

# Stage 2 measures its own timers (5 s step, 15 s down, 60 s re-check): tinc's UDP
# discovery settings stay at their defaults
INIT_ORDER = """
    set AutoConnect no
    set LogLevel 5
    set PingTimeout 3
"""


def padded_packet(src: str, dst: str, size: int) -> bytes:
    """An IPv4/ICMP echo request of size bytes, so a capture can tell data from probes and pings."""
    packet = ipv4_packet(src, dst)
    if size <= len(packet):
        return packet
    body = packet[20:] + b"x" * (size - len(packet))
    return packet[:2] + struct.pack("!H", size) + packet[4:20] + body


class Sender:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """Hands a node its fd device, then sends dst burst packets from src every interval s."""

    def __init__(self, src: str, dst: str, size: int = 0) -> None:
        self.packet = padded_packet(src, dst, size)
        self.paused = False
        self.interval = 0.2
        self.burst = 1
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        fd, self.base = tempfile.mkstemp()
        os.close(fd)
        self.path = self.base + ".socket"
        self.unix.bind(self.path)
        self.unix.listen(1)
        self.mine, self.his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.running = True
        threading.Thread(target=self._hand_over, daemon=True).start()

    def _hand_over(self) -> None:
        conn, _ = self.unix.accept()
        with conn:
            fds = array.array("i", [self.his.fileno()])
            conn.sendmsg([b" "], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
        while self.running:
            if self.paused:
                time.sleep(0.05)
                continue
            try:
                for _ in range(self.burst):
                    self.mine.send(self.packet)
            except OSError:
                return
            time.sleep(self.interval)

    def stop(self) -> None:
        """Stop sending and close everything."""
        self.running = False
        time.sleep(0.3)
        for sock in (self.unix, self.mine, self.his):
            sock.close()
        os.remove(self.path)
        os.remove(self.base)  # the placeholder mkstemp() made for the name


def drain(sender: Sender) -> None:
    """Read what the node writes to its device: it waits once nobody does."""
    while sender.running:
        if select.select([sender.mine], [], [], 0.1)[0]:
            sender.mine.recv(65536)


def dump_line(node: Tinc, peer: str) -> str:
    """peer's line in node's `dump nodes`, or ""."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        if line.split(" ", 1)[0] == peer:
            return line
    return ""


def field(node: Tinc, peer: str, name: str) -> int:
    """A numeric field of peer in node's `dump nodes` (status and options in hex), or -1."""
    cols = dump_line(node, peer).split()
    if name not in cols:
        return -1
    value = cols[cols.index(name) + 1]
    return int(value, 16) if name in ("status", "options") else int(value)


def path_in_use(node: Tinc, peer: str) -> str:
    """The "Path in use" of `tinc info peer` on node."""
    out, _ = node.cmd("info", peer)
    match = re.search(r"^Path in use:\s+(\S+)", out, re.M)
    return match.group(1) if match else ""


def min_mtu(node: Tinc, peer: str) -> int:
    """The path MTU node has confirmed to peer by UDP (dump nodes "(min N"), or -1."""
    match = re.search(r"\(min (\d+)", dump_line(node, peer))
    return int(match.group(1)) if match else -1


def udp_confirmed(node: Tinc, peer: str) -> bool:
    """node has confirmed UDP with peer."""
    return bool(field(node, peer, "status") & STATUS_UDP_CONFIRMED)


def arrives(src: Tinc, dst: Tinc, timeout: float = 20, count: int = 10) -> None:
    """src's packets keep reaching dst."""
    before = field(dst, src.name, "rx")
    wait_for(
        f"{dst} receives {src}'s packets",
        lambda: field(dst, src.name, "rx") >= before + count,
        timeout,
    )


def black_hole(one: Tinc, other: Tinc, holes: T.List[socket.socket]) -> None:
    """Pin one's UDP address of other at a socket nobody reads: UDP from one to other fails."""
    hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hole.bind(("127.0.0.1", 0))
    holes.append(hole)
    one.cmd("set", f"{other}.UDPAddress", f"127.0.0.1 {hole.getsockname()[1]}")


def listening(node: Tinc) -> T.List[str]:
    """The local addresses node's tincd listens on (TCP and UDP), from ss."""
    out = subp.run(
        ["ss", "-Hlntup"],
        stdout=subp.PIPE,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout
    return [
        line.split()[4]
        for line in out.splitlines()
        if f"pid={node.pid}," in line and len(line.split()) > 4
    ]


def pair(  # pylint: disable=too-many-arguments
    ctx: Test,
    *,
    a_extra: str = "",
    b_extra: str = "",
    v6: bool = True,
    init: str = INIT,
    size: int = 0,
) -> T.Tuple[Tinc, Tinc, Sender]:
    """b (dummy device) started; a (fd device sending to b) set up, not started.
    a knows b at ::1 first (unless not v6), then 127.0.0.1, and dials it; b knows a at
    127.0.0.1 only."""
    sender = Sender("10.98.1.1", "10.98.2.1", size)
    b = ctx.node(init=init + "add Subnet 10.98.2.1/32\n" + b_extra)
    b.start()
    a = ctx.node(
        init=init
        + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
        + a_extra
    )
    a.cmd("set", "Address", "127.0.0.1")
    b.cmd("set", "Address", "127.0.0.1")
    cmd.exchange(a, b)
    a.cmd("del", f"{b}.Address")
    if v6:
        a.cmd("add", f"{b}.Address", "::1")
    a.cmd("add", f"{b}.Address", "127.0.0.1")
    a.cmd("add", "ConnectTo", b.name)
    a.add_script(b.script_up)
    return a, b, sender


def start_a(a: Tinc, b: Tinc) -> None:
    """Start a and wait for its meta connection with b."""
    a.start()
    wait_script(a, b.script_up)


def large_frames(a_port: int, b_port: int, big: int = 400) -> T.Dict[str, int]:
    """3 s of the loopback: a's large UDP packets and TCP segments to b, per entry
    (udp4 .. tcp6); {} without a capture. a's answers to b's probes are small; its
    MTU probes go only on a udp entry in use."""
    cap = Capture(f"(udp and src port {a_port}) or (tcp and dst port {b_port})")
    time.sleep(3)
    if not cap.active:
        return {}
    counts = {}
    for fam, ip in (("4", "ip"), ("6", "ip6")):
        counts[f"udp{fam}"] = cap.read(
            f"{ip} and udp and src port {a_port} and greater {big}"
        )
        counts[f"tcp{fam}"] = cap.read(
            f"{ip} and tcp and dst port {b_port} and greater {big}"
        )
    return counts
