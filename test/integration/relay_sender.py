#!/usr/bin/env python3
"""Test that relayed UDP packets are not lost because of the address they come from.

- A relay r has confirmed b's UDP address, b has not confirmed r's: b takes packets for
  itself from an unknown address if the check of their source's own key passes. It learns
  nothing from that address, and drops forged, changed and replayed packets.
- r supposes b at the same address and port as a (two nodes behind one NAT, b without UDP):
  r still passes on a's packets, whichever of the two came last, but not a copy of them
  that comes from another address.
- Data goes on while the ends renew their keys, and nodes with the legacy protocol, whose
  packets carry no ids, are found at an unknown address as before.
"""

import hashlib
import os
import select
import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import (
    Sender,
    arrives,
    black_hole,
    drain,
    dump_line,
    field,
    udp_confirmed,
)
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Feature, Tinc
from testlib.test import Test, run_cases
from testlib.util import append_line

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
"""
UNKNOWN = "Received UDP packet from unknown source"
PROBE = "Ignoring UDP probe from"
EXPIRE = "Expiring symmetric keys"
DIRECT = bytes(6)


def node_id(node: Tinc) -> bytes:
    """What stands for node at the start of a UDP packet: the recipient's, then the source's."""
    return hashlib.sha512(node.name.encode("utf-8")).digest()[:6]


def udp_socket() -> socket.socket:
    """A socket on a free port of 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    return sock


def port_of(sock: socket.socket) -> int:
    """The local port of sock."""
    return int(sock.getsockname()[1])


class Wire:  # pylint: disable=too-many-instance-attributes
    """UDP on its way between the nodes: sockets, and a thread that passes the packets on."""

    def __init__(self) -> None:
        self.front, self.known, self.unknown = (udp_socket() for _ in range(3))
        self.relayed: T.List[bytes] = []
        self.to_unknown = 0
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.port = port_of(self.front)

    def _run(self) -> None:
        socks = [self.front, self.known, self.unknown]
        while self.running:
            for sock in select.select(socks, [], [], 0.1)[0]:
                data, addr = sock.recvfrom(65536)
                self.handle(sock, data, addr[1])

    def handle(self, sock: socket.socket, data: bytes, port: int) -> None:
        """Pass on data, which came from port."""
        raise NotImplementedError

    def stop(self) -> None:
        """End the thread and close the sockets."""
        self.running = False
        if self.thread.ident:
            self.thread.join()
        for sock in (self.front, self.known, self.unknown):
            sock.close()


class Behind(Wire):
    """r reaches b at front. What r sends b itself reaches b from known, what r relays from
    unknown, an address that nobody told b about."""

    def __init__(self, relay: int, target: int) -> None:
        super().__init__()
        self.lose = False
        self.lost = 0
        self.ends = relay, target
        self.thread.start()

    def handle(self, sock: socket.socket, data: bytes, port: int) -> None:
        relay, target = (("127.0.0.1", port) for port in self.ends)
        if sock is self.unknown:
            self.to_unknown += 1
        elif sock is self.known:
            self.front.sendto(data, relay)
        elif data[:6] == DIRECT:
            self.known.sendto(data, target)
        elif self.lose:
            self.lost += 1
        else:
            self.relayed.append(data)
            self.unknown.sendto(data, target)


class Shared(Wire):
    """The one address of two nodes behind a NAT: what r sends there reaches a, what a sends
    reaches r from there."""

    def __init__(self, relay: int) -> None:
        super().__init__()
        self.relay = relay
        self.node = 0

    def handle(self, sock: socket.socket, data: bytes, port: int) -> None:
        if sock is not self.front:
            self.to_unknown += 1
        elif port == self.relay:
            self.front.sendto(data, ("127.0.0.1", self.node))
        else:
            if data[:6] != DIRECT:
                self.relayed.append(data)
            self.front.sendto(data, ("127.0.0.1", self.relay))


class Moved(Wire):
    """All packets to the target reach it from unknown, and what it answers there goes back."""

    def __init__(self, target: int) -> None:
        super().__init__()
        self.target = target
        self.client = 0
        self.thread.start()

    def handle(self, sock: socket.socket, data: bytes, port: int) -> None:
        if sock is self.front:
            self.client = port
            self.unknown.sendto(data, ("127.0.0.1", self.target))
        else:
            self.to_unknown += 1
            self.front.sendto(data, ("127.0.0.1", self.client))


class Net:
    """a - r - b: a sends b packets. UDP between a and b themselves gets lost."""

    def __init__(self, ctx: Test, b_extra: str = "", extra: str = "") -> None:
        self.ctx = ctx
        self.holes: T.List[socket.socket] = []
        self.wires: T.List[Wire] = []
        self.senders = (
            Sender("10.98.1.1", "10.98.2.1"),
            Sender("10.98.2.1", "10.98.1.1"),
        )
        for sender in self.senders:
            sender.paused = True
            threading.Thread(target=drain, args=(sender,), daemon=True).start()
        self.r = ctx.node(init=INIT)
        self.a = self._end(1, extra)
        self.b = self._end(2, b_extra + extra)
        self.r.start()
        for node in (self.a, self.b):
            cmd.exchange(self.r, node)
            node.cmd("add", "ConnectTo", self.r.name)
        cmd.exchange(self.a, self.b)
        black_hole(self.a, self.b, self.holes)
        black_hole(self.b, self.a, self.holes)

    def _end(self, number: int, extra: str) -> Tinc:
        path = self.senders[number - 1].path
        return self.ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {path}\nadd Subnet 10.98.{number}.1/32\n"
            + extra
        )

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        for sender in self.senders:
            sender.stop()
        for wire in self.wires:
            wire.stop()
        for hole in self.holes:
            hole.close()

    def send(self) -> None:
        """a starts to send once it sees b."""
        wait_for("a reaches b", lambda: field(self.a, self.b.name, "status") & 0x10 > 0)
        self.senders[0].paused = False

    def quiet(self) -> int:
        """a stops. Returns how many packets b has from it when no more come."""
        self.senders[0].paused = True
        seen = [-1]

        def settled() -> bool:
            time.sleep(0.5)
            seen.append(field(self.b, self.a.name, "rx"))
            return seen[-1] == seen[-2]

        wait_for("the last packet", settled)
        return seen[-1]


def refused(node: Tinc, sock: socket.socket) -> int:
    """How many packets from sock node has dropped as from an unknown source."""
    return read_log(node).count(f"{UNKNOWN} 127.0.0.1 port {port_of(sock)}\n")


def is_refused(what: str, node: Tinc, sock: socket.socket, packet: bytes) -> None:
    """node drops packet when it comes from sock."""
    before = refused(node, sock)
    sock.sendto(packet, ("127.0.0.1", node.port))
    wait_for(f"{what} to be refused", lambda: refused(node, sock) == before + 1)


def flip(packet: bytes, pos: int) -> bytes:
    """packet with one bit changed at pos."""
    pos %= len(packet)
    return packet[:pos] + bytes([packet[pos] ^ 1]) + packet[pos + 1 :]


def behind(net: Net) -> Behind:
    """Start a and b, with b's UDP address at r in front of it."""
    net.a.start()
    net.b.start()
    wire = Behind(net.r.port, net.b.port)
    net.wires.append(wire)
    net.r.cmd("set", f"{net.b}.UDPAddress", f"127.0.0.1 {wire.port}")
    net.send()
    wait_for("r confirms b", lambda: udp_confirmed(net.r, net.b.name))
    wait_for("r relays by UDP", lambda: len(wire.relayed) > 10)
    return wire


def test_unknown_relay(ctx: Test) -> None:
    """b takes what r relays from an address b does not know, and only what is genuine."""
    with Net(ctx) as net:
        a, b = net.a, net.b
        wire = behind(net)
        arrives(a, b, 8, count=20)
        check.equals(0, refused(b, wire.unknown))

        log.info("b learns nothing from the address")
        check.false(udp_confirmed(b, a.name))
        check.not_in(f"port {port_of(wire.unknown)} ", b.cmd("dump", "nodes")[0])
        check.equals(0, wire.to_unknown)

        log.info("forged, changed and replayed packets")
        before = net.quiet()
        good = wire.relayed[-1]
        ids = node_id(b) + node_id(a)
        check.equals(ids, good[:12])
        stranger = udp_socket()
        net.holes.append(stranger)
        for sock in (wire.unknown, stranger):
            for what, packet in {
                "a forged packet": ids + os.urandom(100),
                "a forged packet with the right number": good[:16] + os.urandom(100),
                "a short packet": ids + b"x",
                "only the ids": ids,
                "a changed number": flip(good, 13),
                "a changed start": flip(good, 17),
                "a changed end": flip(good, -1),
                "another source": ids[:6] + node_id(net.r) + good[12:],
                "itself as the source": ids[:6] + ids[:6] + good[12:],
                "an unknown source": ids[:6] + os.urandom(6) + good[12:],
                "a replay": good,
                "an older replay": wire.relayed[0],
            }.items():
                is_refused(what, b, sock, packet)
        check.equals(before, field(b, a.name, "rx"))
        check.equals(0, wire.to_unknown)

        log.info("the key still works")
        net.senders[0].paused = False
        arrives(a, b, 8)
        check.equals(0, read_log(b).count("restarting SPTPS"))


def test_long_loss(ctx: Test) -> None:
    """More packets get lost on the way to b than its replay window holds (128): b takes what comes
    after them, but for the first few. b's order starts with TCP, so it never confirms r's UDP.
    """
    with Net(ctx, "set PathOrder tcp4,udp4\n") as net:
        a, b = net.a, net.b
        wire = behind(net)
        arrives(a, b, 8)
        check.false(udp_confirmed(b, net.r.name))
        wire.lose = True
        net.senders[0].interval = 0.005
        wait_for("the loss", lambda: wire.lost > 200, 30)
        net.senders[0].interval = 0.1
        wire.lose = False
        before, sent = field(b, a.name, "rx"), len(wire.relayed)
        time.sleep(5)
        sent, received = len(wire.relayed) - sent, field(b, a.name, "rx") - before
        log.info("%d lost, then %d sent, %d arrived", wire.lost, sent, received)
        check.greater(sent, 20)
        check.greater(received, sent - 8)
        check.equals(0, read_log(b).count("restarting SPTPS"))


def probe_of_a(net: Net) -> bytes:
    """A probe that a sent to b directly, made to look like a relayed packet."""
    net.holes[0].settimeout(15)
    while True:
        data = net.holes[0].recv(65536)
        if data[:12] == DIRECT + node_id(net.a):
            return node_id(net.b) + data[6:]


def test_probe(ctx: Test) -> None:
    """The ids in a packet are not sealed. A probe does not confirm an address this way."""
    with Net(ctx) as net:
        net.a.start()
        net.b.start()
        net.send()
        arrives(net.a, net.b, 8)
        sock = udp_socket()
        net.holes.append(sock)
        probe = probe_of_a(net)
        sock.sendto(probe, ("127.0.0.1", net.b.port))
        wait_for(
            "the probe to be ignored", lambda: f"{PROBE} {net.a}" in read_log(net.b)
        )
        check.false(udp_confirmed(net.b, net.a.name))
        check.not_in(f"port {port_of(sock)} ", net.b.cmd("dump", "nodes")[0])
        sock.setblocking(False)
        check.equals([], select.select([sock], [], [], 1)[0])


def test_path_order(ctx: Test) -> None:
    """Without a udp4 entry in b's PathOrder it takes no such packet by IPv4."""
    with Net(ctx, "set PathOrder tcp4,udp6\n") as net:
        net.a.start()
        net.b.start()
        net.send()
        arrives(net.a, net.b, 8)
        sock = udp_socket()
        net.holes.append(sock)
        is_refused("the probe", net.b, sock, probe_of_a(net))
        check.not_in(PROBE, read_log(net.b))


def test_renewal(ctx: Test) -> None:
    """a and b renew their key while b does not know where r's packets come from."""
    if Feature.LEGACY_PROTOCOL not in ctx.node().features:
        return  # KeyExpire only exists with the legacy protocol
    with Net(ctx, extra="set KeyExpire 6\n") as net:
        a, b = net.a, net.b
        wire = behind(net)
        net.quiet()
        start = field(a, b.name, "tx"), field(b, a.name, "rx"), len(wire.relayed)
        logs = [read_log(node) for node in (a, b)]
        net.senders[0].interval = 0.02
        net.senders[0].paused = False
        for node, old in zip((a, b), logs):
            want = old.count(EXPIRE) + 3
            wait_for(
                f"three renewals of {node}",
                lambda node=node, want=want: read_log(node).count(EXPIRE) >= want,  # type: ignore
                40,
            )
        arrives(a, b, 8, count=100)
        received = net.quiet() - start[1]
        sent = field(a, b.name, "tx") - start[0]
        by_udp = len(wire.relayed) - start[2]
        log.info("%d packets sent, %d by UDP, %d arrived", sent, by_udp, received)
        check.greater(by_udp, sent * 9 // 10)
        check.greater(received, sent * 99 // 100 - 1)
        check.equals(0, wire.to_unknown)
        check.equals(0, refused(b, wire.unknown))
        for node, old in zip((a, b), logs):
            check.equals(0, read_log(node)[len(old) :].count("restarting SPTPS"))


def test_legacy(ctx: Test) -> None:
    """Two nodes without SPTPS: b finds out by the seal alone that a is at another address."""
    if Feature.LEGACY_PROTOCOL not in ctx.node().features:
        return
    sender = Sender("10.98.1.1", "10.98.2.1")
    threading.Thread(target=drain, args=(sender,), daemon=True).start()
    b = ctx.node(init=INIT + "set DeviceType dummy\nadd Subnet 10.98.2.1/32\n")
    append_line(b.sub("tinc.conf"), "ExperimentalProtocol = no")
    b.start()
    wire = Moved(b.port)
    try:
        a = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        append_line(a.sub("tinc.conf"), "ExperimentalProtocol = no")
        cmd.exchange(a, b)
        a.cmd("set", f"{b}.UDPAddress", f"127.0.0.1 {wire.port}")
        a.cmd("add", "ConnectTo", b.name)
        a.start()
        wait_for("UDP from a to b", lambda: udp_confirmed(a, b.name))
        arrives(a, b, 8, count=20)
        where = f" at 127.0.0.1 port {port_of(wire.unknown)} "
        wait_for("a's address at b", lambda: where in dump_line(b, a.name))
        check.greater(wire.to_unknown, 0)
        is_refused("a forged packet", b, wire.known, os.urandom(120))
    finally:
        sender.stop()
        wire.stop()


def relayed(net: Net) -> int:
    """How many packets from a r has sent on to b."""
    start, to = f"Sending packet from {net.a} (", f") to {net.b} ("
    return sum(start in line and to in line for line in read_log(net.r).splitlines())


def shared_address(ctx: Test, a_first: bool) -> None:
    """r holds a and b at one address. The one that came last is found first."""
    with Net(ctx) as net:
        r, a, b = net.r, net.a, net.b
        wire = Shared(r.port)
        net.wires.append(wire)
        for node in (a, b):
            r.cmd("set", f"{node}.UDPAddress", f"127.0.0.1 {wire.port}")
        a.cmd("set", f"{r}.UDPAddress", f"127.0.0.1 {wire.port}")
        black_hole(b, r, net.holes)
        r.cmd("set", f"{b}.TCPOnly", "yes")
        b.cmd("set", f"{r}.TCPOnly", "yes")

        def start(node: Tinc) -> None:
            node.start()
            if node is a:
                wire.node = a.port
                wire.thread.start()
                wait_for("r confirms a", lambda: udp_confirmed(r, a.name))
                wait_for("a confirms r", lambda: udp_confirmed(a, r.name))
            else:
                wait_for("b at r", lambda: field(r, b.name, "status") & 0x10 > 0)

        for node in (a, b) if a_first else (b, a):
            start(node)
        net.send()
        arrives(a, b, 8, count=20)
        check.true(udp_confirmed(r, a.name))
        check.false(udp_confirmed(r, b.name))
        for node in (a, b):
            check.is_in(f" at 127.0.0.1 port {wire.port} ", dump_line(r, node.name))
        wait_for("a's packets at r by UDP", lambda: len(wire.relayed) > 10)

        log.info("the same packet from another address")
        net.quiet()
        before = relayed(net)
        check.equals(node_id(b) + node_id(a), wire.relayed[-1][:12])
        is_refused("a copy", r, wire.unknown, wire.relayed[-1])
        check.equals(before, relayed(net))


def test_shared_b_last(ctx: Test) -> None:
    """b, the one without UDP, comes last."""
    shared_address(ctx, a_first=True)


def test_shared_a_last(ctx: Test) -> None:
    """a comes last."""
    shared_address(ctx, a_first=False)


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "a relay at an unknown address": test_unknown_relay,
    "a long loss before such a relay": test_long_loss,
    "a probe from an unknown address": test_probe,
    "no udp entry in PathOrder": test_path_order,
    "new keys through such a relay": test_renewal,
    "legacy protocol at an unknown address": test_legacy,
    "one address for two, the silent one last": test_shared_b_last,
    "one address for two, the silent one first": test_shared_a_last,
}

run_cases(CASES)
