#!/usr/bin/env python3
"""Test that a node's UDP address and the socket for it are always of the same family.

One end sends to the other one by IPv4 and gets its packets by IPv6. The socket that a packet
came in on is remembered for the next one to its sender, but one for IPv6 cannot send to an
IPv4 address: the system refuses the packet, and it is lost.

- pinned: UDPAddress is an IPv4 address at one end and an IPv6 address at the other one.
- UDPPassive = no: one end stays with the IPv4 address it knows, whatever the packets say.
- no answer: the same, but b does not listen on IPv4: a goes on asking there.
- relay: r passes on a's data to b, whose UDPAddress is an IPv4 address. b reaches r by IPv6.

No address is taken by name here: what localhost means is up to the computer.
"""

import socket
import threading
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, arrives, black_hole, drain, field, udp_confirmed
from testlib.pin import node_info, read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryInterval 1
    set UDPDiscoveryKeepaliveInterval 1
    set Address 127.0.0.1
"""
SIZE = 300
COUNT = 200
REFUSED = "Error sending UDP"


class Net:
    """a sends data to b, directly or over r."""

    def __init__(self, ctx: Test, relay: bool = False) -> None:
        self.holes: T.List[socket.socket] = []
        self.sender = Sender("10.98.1.1", "10.98.2.1", SIZE)
        self.sender.paused = True
        self.sender.interval = 0.05
        threading.Thread(target=drain, args=(self.sender,), daemon=True).start()
        self.a = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {self.sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        self.b = ctx.node(init=INIT + "add Subnet 10.98.2.1/32\n")
        # The one that sends to b
        self.last = ctx.node(init=INIT) if relay else self.a

    def start(self, address: str) -> None:
        """b, the last to start, finds the one that sends to it at address."""
        self.last.start()
        cmd.exchange(self.last, self.b)
        self.b.cmd("set", f"{self.last}.Address", address)
        self.b.cmd("add", "ConnectTo", self.last.name)
        if self.last is not self.a:
            for node in (self.last, self.b):
                cmd.exchange(node, self.a)
            black_hole(self.a, self.b, self.holes)
            black_hole(self.b, self.a, self.holes)
            self.a.cmd("add", "ConnectTo", self.last.name)
            self.a.start()

    def run(self) -> None:
        """All of a's data arrives by UDP, and nobody was refused a packet by the system."""
        self.b.start()
        wait_for("a reaches b", lambda: field(self.a, self.b.name, "status") & 0x10 > 0)
        self.sender.paused = False
        arrives(self.a, self.b)
        wait_for("UDP", lambda: udp_confirmed(self.last, self.b.name))
        arrives(self.a, self.b, count=COUNT)
        for node in (self.last, self.b):
            for line in read_log(node).splitlines():
                check.not_in(REFUSED, line)
        host, port, _ = node_info(self.last, self.b.name)
        log.info("%s sends to %s port %d", self.last, host, port)
        check.equals(("127.0.0.1", self.b.port), (host, port))

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.sender.stop()
        for hole in self.holes:
            hole.close()


def test_pinned(ctx: Test) -> None:
    """Each end has its own UDPAddress for the other one, without a port."""
    with Net(ctx) as net:
        net.start("127.0.0.1")
        net.a.cmd("set", f"{net.b}.UDPAddress", "127.0.0.1")
        net.a.cmd("reload")
        net.b.cmd("set", f"{net.a}.UDPAddress", "::1")
        net.run()
        wait_for("UDP of b", lambda: udp_confirmed(net.b, net.a.name))
        check.equals(("::1", net.a.port), node_info(net.b, net.a.name)[:2])


def test_passive_off(ctx: Test) -> None:
    """a does not learn b's address from the packets that b sends it by IPv6."""
    with Net(ctx) as net:
        net.start("127.0.0.1")
        net.a.cmd("set", f"{net.b}.UDPPassive", "no")
        net.a.cmd("reload")
        net.b.cmd("set", f"{net.a}.UDPAddress", "::1")
        net.run()
        check.is_in(
            f"of {net.b} from its own packet (UDPPassive = no)", read_log(net.a)
        )


def test_no_answer(ctx: Test) -> None:
    """a's questions to b's IPv4 address leave, although b's own packets come by IPv6."""
    with Net(ctx) as net:
        net.start("127.0.0.1")
        net.a.cmd("set", f"{net.b}.UDPPassive", "no")
        net.a.cmd("reload")
        net.b.cmd("set", f"{net.a}.UDPAddress", "::1")
        net.b.cmd("set", "BindToAddress", "::1")
        net.b.start()
        asked = f"to {net.b} (127.0.0.1 port {net.b.port}) via"
        wait_for("a's questions", lambda: read_log(net.a).count(asked) > 30, 60)
        text = read_log(net.a)
        check.is_in(f"of {net.b} from its own packet (UDPPassive = no)", text)
        check.false(udp_confirmed(net.a, net.b.name))
        for line in text.splitlines():
            check.not_in(REFUSED, line)


def test_relay(ctx: Test) -> None:
    """b's probes reach r by IPv6 while r passes on a's data by IPv4."""
    with Net(ctx, relay=True) as net:
        net.start("::1")
        net.last.cmd("set", f"{net.b}.UDPAddress", "127.0.0.1")
        net.last.cmd("reload")
        net.run()


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "pinned to two families": test_pinned,
    "UDPPassive = no": test_passive_off,
    "no answer yet": test_no_answer,
    "a relay": test_relay,
}

run_cases(CASES)
