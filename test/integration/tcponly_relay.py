#!/usr/bin/env python3
"""Test that nodes which meet only through others reach each other when packets go by TCP.

A node asks a neighbour for no data key if TCPOnly holds for the two. It must not wait for
one either when it relays to that neighbour: the packets are sealed for the recipient, and
the relay never opens them. It hands them to the neighbour itself, never to its next hop,
which can be another node if TCPOnly is set for some links only. Other packets it still
drops until it has a key; if that goes on, the log says so.
"""

import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, arrives, black_hole, drain, dump_line, field
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases
from testlib.util import random_string

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set PingTimeout 3
"""
TCPONLY = "set TCPOnly yes\n"

STATUS_VALIDKEY = 0x02
STATUS_REACHABLE = 0x10

NO_KEY = "Cannot relay TCP packets to"


class Net:
    """A few nodes, the links between them, and the two that send each other packets."""

    def __init__(self, ctx: Test) -> None:
        self.ctx = ctx
        self.senders: T.List[Sender] = []
        self.holes: T.List[socket.socket] = []

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        for sender in self.senders:
            sender.stop()
        for hole in self.holes:
            hole.close()

    def relay(self, extra: str = "", name: str = "") -> Tinc:
        """A node that only passes packets on."""
        return self.ctx.node(init=INIT + extra, name=name)

    def end(self, extra: str = "", name: str = "") -> Tinc:
        """One of the two ends: it sends packets to the other one once start_sending() is called."""
        number = len(self.senders) + 1
        sender = Sender(f"10.98.{number}.1", f"10.98.{3 - number}.1")
        sender.paused = True
        self.senders.append(sender)
        threading.Thread(target=drain, args=(sender,), daemon=True).start()
        return self.ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.{number}.1/32\n"
            + extra,
            name=name,
        )

    def start_sending(self, one: Tinc, other: Tinc) -> None:
        """Both ends send, from the moment on when they see each other."""
        for node, peer in ((one, other), (other, one)):
            wait_for(
                f"{node} reaches {peer}",
                lambda n=node, p=peer: max(0, field(n, p.name, "status"))  # type: ignore
                & STATUS_REACHABLE
                != 0,
            )
        for sender in self.senders:
            sender.paused = False


def link(
    hub: Tinc, spoke: Tinc, weight: int = 0, tcponly: bool = False, dial: bool = True
) -> None:
    """spoke connects to hub, which runs already."""
    cmd.exchange(hub, spoke)
    for node, peer in ((hub, spoke), (spoke, hub)):
        if weight:
            node.cmd("set", f"{peer}.Weight", str(weight))
        if tcponly:
            node.cmd("set", f"{peer}.TCPOnly", "yes")
    if dial:
        spoke.cmd("add", "ConnectTo", hub.name)


def not_connected(one: Tinc, other: Tinc) -> None:
    """one and other have no meta connection: what arrives came through others."""
    check.not_in(f"{other} at", one.cmd("dump", "connections")[0])


def both_ways(one: Tinc, other: Tinc, timeout: float = 8) -> None:
    """Packets arrive at both ends."""
    arrives(one, other, timeout)
    arrives(other, one, timeout)
    not_connected(one, other)


def relayed(relay: Tinc, one: Tinc, other: Tinc, how: str = "") -> int:
    """How many packets from one to other this relay sent on, how: "(UDP)", "(TCP)" or all."""
    start, to = f"Sending packet from {one} (", f") to {other} ("
    return sum(
        start in line and to in line and line.endswith(how)
        for line in read_log(relay).splitlines()
    )


def star(net: Net, one: str, middle: str, other: str, hole: bool = False) -> None:
    """a - j - c: a and c only know each other through j. With hole, a's UDP to j gets lost."""
    a, j, c = net.end(one), net.relay(middle), net.end(other)
    j.start()
    link(j, a)
    link(j, c)
    cmd.exchange(a, c)
    if hole:
        black_hole(a, j, net.holes)
    for node in (a, c):
        node.start()
    net.start_sending(a, c)
    both_ways(a, c)
    log.info(
        "j passed on %d packets by TCP, %d by UDP",
        relayed(j, a, c, "(TCP)"),
        relayed(j, a, c, "(UDP)"),
    )
    if TCPONLY in other:
        check.equals(0, relayed(j, a, c, "(UDP)"))


def test_all(ctx: Test) -> None:
    """TCPOnly on all three."""
    with Net(ctx) as net:
        star(net, TCPONLY, TCPONLY, TCPONLY)


def test_recipient(ctx: Test) -> None:
    """TCPOnly on c alone, and a's UDP to j does not work."""
    with Net(ctx) as net:
        star(net, "", "", TCPONLY, hole=True)


def test_sender(ctx: Test) -> None:
    """TCPOnly on a alone: j has a key with c."""
    with Net(ctx) as net:
        star(net, TCPONLY, "", "")


def test_udp(ctx: Test) -> None:
    """Without TCPOnly the packets are relayed by UDP. UDP between a and c themselves gets lost."""
    with Net(ctx) as net:
        a, j, c = net.end(), net.relay(), net.end()
        j.start()
        link(j, a)
        link(j, c)
        cmd.exchange(a, c)
        black_hole(a, c, net.holes)
        black_hole(c, a, net.holes)
        a.start()
        c.start()
        net.start_sending(a, c)
        both_ways(a, c)
        wait_for("relaying by UDP", lambda: relayed(j, a, c, "(UDP)") > 10)
        by_tcp = relayed(j, a, c, "(TCP)")
        arrives(a, c)
        check.equals(by_tcp, relayed(j, a, c, "(TCP)"))


def chain(net: Net, wrong_key: bool = False) -> T.Tuple[Tinc, Tinc, Tinc, Tinc]:
    """a - j - k - c, TCPOnly on all. With wrong_key, j can never get a data key with c."""
    a, j, k, c = net.end(TCPONLY), net.relay(TCPONLY), net.relay(TCPONLY), net.end(TCPONLY)  # fmt: skip
    k.start()
    link(k, j)
    cmd.exchange(j, c)
    if wrong_key:
        key = cmd.get(j, f"{k}.Ed25519PublicKey")
        j.cmd("set", f"{c}.Ed25519PublicKey", key)
    j.start()
    link(j, a)
    link(k, c)
    cmd.exchange(a, c)
    cmd.exchange(a, k)
    a.start()
    c.start()
    net.start_sending(a, c)
    return a, j, k, c


def test_chain(ctx: Test) -> None:
    """Two relays, and nothing about a missing key in the log of a healthy start."""
    with Net(ctx) as net:
        a, j, k, c = chain(net)
        both_ways(a, c)
        time.sleep(14)
        for node in (a, j, k, c):
            check.not_in(NO_KEY, read_log(node))


def test_no_key(ctx: Test) -> None:
    """j is not c's neighbour and gets no key for it: one line in the log, not one per packet."""
    with Net(ctx) as net:
        _, j, _, c = chain(net, wrong_key=True)
        time.sleep(8)
        check.equals(0, read_log(j).count(NO_KEY))
        wait_for("the line in j's log", lambda: NO_KEY in read_log(j), 8)
        time.sleep(10)
        lines = [line for line in read_log(j).splitlines() if NO_KEY in line]
        log.info("j says: %s", lines)
        check.equals(1, len(lines))
        check.is_in(f"{NO_KEY} {c} (", lines[0])
        check.false(field(j, c.name, "status") & STATUS_VALIDKEY)


def next_hop(node: Tinc, peer: Tinc) -> str:
    """The node through which node reaches peer."""
    cols = dump_line(node, peer.name).split()
    return cols[cols.index("nexthop") + 1] if "nexthop" in cols else ""


def corner(ctx: Test, weight_jc: int, weight_bc: int, circle: bool) -> None:
    """d - j - c, where j is c's neighbour with TCPOnly, but b is j's next hop for c.

    That takes a and b, neighbours of both j and c. Through a, all links without TCPOnly,
    j finds c again as a node that is not indirect; then b's link, with TCPOnly but cheaper
    than j's own, wins the next hop. d has TCPOnly, so all it sends goes to j by TCP.
    With circle, j is b's next hop for c in turn.
    """
    with Net(ctx) as net:
        names = {role: role + random_string(9) for role in "abcdj"}
        # graph.c takes the links of a node in the order of the names: a before b, c before j
        d, c = (
            net.end(extra, name)
            for extra, name in ((TCPONLY, names["d"]), ("", names["c"]))
        )
        a, b, j = (net.relay(name=names[role]) for role in "abj")
        for hub in (j, a, b):
            hub.start()
        link(j, a, 1)
        link(j, b, 1)
        link(j, d, 1)
        link(j, c, weight_jc, tcponly=True)
        link(a, c, 1, dial=False)
        link(b, c, weight_bc, tcponly=True, dial=False)
        cmd.exchange(d, c)
        for node in (d, c):
            node.start()
        for node in (a, b):
            node.cmd("reload")
        net.start_sending(d, c)
        wait_for(
            "a data key",
            lambda: field(d, c.name, "status") & STATUS_VALIDKEY != 0
            and field(c, d.name, "status") & STATUS_VALIDKEY != 0,
        )

        for hub in (a, b):
            c.cmd("add", "ConnectTo", hub.name)
        c.cmd("reload")
        wait_for("b as j's next hop for c", lambda: next_hop(j, c) == b.name)
        wait_for(
            "b's next hop for c",
            lambda: next_hop(b, c) == (j if circle else c).name,
        )
        check.is_in(f"{c} at", j.cmd("dump", "connections")[0])

        sent, passed = field(d, c.name, "tx"), relayed(j, d, c)
        elsewhere = relayed(a, d, c) + relayed(b, d, c)
        arrives(d, c, 8, count=20)
        passed = relayed(j, d, c) - passed
        sent = field(d, c.name, "tx") - sent
        log.info("d sent %d packets, j passed on %d", sent, passed)
        check.equals(b.name, next_hop(j, c))
        # None comes by twice, and none takes another way
        check.true(passed <= sent)
        check.equals(elsewhere, relayed(a, d, c) + relayed(b, d, c))


def test_corner(ctx: Test) -> None:
    """The next hop would pass the packets on to c."""
    corner(ctx, weight_jc=5, weight_bc=1, circle=False)


def test_circle(ctx: Test) -> None:
    """The next hop's next hop is j again: the packets must not go round between the two.

    The requests for a key between b and c do go round in such a net, here too: they follow
    the next hops. That is another matter; the packets have to arrive all the same.
    """
    corner(ctx, weight_jc=20, weight_bc=5, circle=True)


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "all have TCPOnly": test_all,
    "only the recipient has TCPOnly": test_recipient,
    "only the sender has TCPOnly": test_sender,
    "nobody has TCPOnly": test_udp,
    "two relays": test_chain,
    "a key that never comes": test_no_key,
    "another next hop": test_corner,
    "a next hop that would send it back": test_circle,
}

run_cases(CASES)
