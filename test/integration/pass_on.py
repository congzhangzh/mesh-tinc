#!/usr/bin/env python3
"""Test whose packets a node passes on by UDP.

a - j - r - b: b wants its data over r (IndirectData), so a hands r packets for b by UDP, although the
two have no connection. r has no data for a, so it never asks whether a's address is right.

- The address from which a's sealed probes come is enough for passing on, and for nothing else.
- When a's port changes, its next probe tells r.
- Without new probes that ends.
- When r is gone for good, a forgets that its data for b went over it.
- A packet of a's own that comes back to a does not go out again: that would never end.
"""

import re
import socket
import threading
import time
import typing as T

from testlib import cmd, check
from testlib.log import log
from testlib.pathorder import Sender, arrives, drain, dump_line, field, udp_confirmed
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryKeepaliveInterval 2
"""
SIZE = 300
DATA_SIZE = range(SIZE + 10, SIZE + 60)  # sealed
BELIEVED = 60


class Wire:
    """Between a and r: r sees a at the address of outside, which can change."""

    def __init__(self, target: int) -> None:
        self.target = ("127.0.0.1", target)
        self.inside = self._socket()
        self.outside = self._socket()
        self.port = int(self.inside.getsockname()[1])
        self.a: T.Any = None
        self.cut = False
        self.data = b""  # the last one from a
        self.count = 0
        for run in (self._there, self._back):
            threading.Thread(target=run, daemon=True).start()

    @staticmethod
    def _socket() -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.2)
        return sock

    def _there(self) -> None:
        while True:
            try:
                packet, self.a = self.inside.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(packet) in DATA_SIZE:
                self.data = packet
                self.count += 1
            if not self.cut:
                self.outside.sendto(packet, self.target)

    def _back(self) -> None:
        while True:
            try:
                packet = self.outside.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                if self.outside.fileno() == -1 and self.inside.fileno() == -1:
                    return
                continue
            if self.a:
                self.inside.sendto(packet, self.a)

    def move(self) -> None:
        """Another port for a."""
        old, self.outside = self.outside, self._socket()
        time.sleep(0.5)
        old.close()

    def stop(self) -> None:
        """Pull it out."""
        self.inside.close()
        self.outside.close()


class Net:
    """The four of them. a's data for b goes over the wire to r."""

    def __init__(self, ctx: Test) -> None:
        self.sender = Sender("10.98.1.1", "10.98.2.1", SIZE)
        self.sender.interval = 0.05
        self.sender.paused = True
        threading.Thread(target=drain, args=(self.sender,), daemon=True).start()
        self.a = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {self.sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        dummy = INIT + "set DeviceType dummy\n"
        self.b = ctx.node(
            init=dummy + "add Subnet 10.98.2.1/32\nset IndirectData yes\n"
        )
        # r passes the key exchange on and asks a then; it forgets the answer, and does not ask again
        self.r = ctx.node(
            init=dummy + "set AddressFamily ipv4\nset UDPDiscoveryTimeout 5\n"
        )
        self.j = ctx.node(init=dummy)
        self.r.start()
        self.j.start()
        for node, to in ((self.r, self.j), (self.b, self.r), (self.a, self.j)):
            cmd.exchange(node, to)
            node.cmd("add", "ConnectTo", to.name)
        for node in (self.r, self.b):
            cmd.exchange(self.a, node)
        cmd.exchange(self.j, self.b)
        self.r.cmd("reload")
        self.wire = Wire(self.r.port)
        self.a.cmd("set", f"{self.r}.UDPAddress", f"127.0.0.1 {self.wire.port}")
        # With an order of its own a sends no probe answers that nobody asked for: they would remind r
        self.a.cmd("set", f"{self.r}.PathOrder", "udp4,tcp4")
        self.b.start()
        self.a.start()
        wait_for("a reaches b", lambda: field(self.a, self.b.name, "status") & 0x10 > 0)
        self.sender.paused = False
        wait_for("a's data on the wire", lambda: self.wire.count > 20)
        self.forgets()

    def forgets(self) -> None:
        """r has asked a once, and was answered. Wait until that counts no more."""
        wait_for("r forgets a", lambda: not udp_confirmed(self.r, self.a.name), 30)

    def passed_on(self, node: Tinc, skip: int = 0) -> int:
        """How many of a's packets for b this node has sent on."""
        return len(
            re.findall(
                rf"Sending packet from {self.a} \([^)]*\) to {self.b} ",
                read_log(node)[skip:],
            )
        )

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.sender.stop()
        self.wire.stop()


def test_passes_on(ctx: Test) -> None:
    """One way only, and a's port changes on the way."""
    with Net(ctx) as net:
        arrives(net.a, net.b, count=50)
        # With b's answers for a, r has asked again. It forgets that too.
        net.forgets()
        log.info("another port")
        net.wire.move()
        arrives(net.a, net.b, count=50)


def test_ends(ctx: Test) -> None:
    """a's probes stop. Its data from there goes on, and is not passed on for ever."""
    with Net(ctx) as net:
        arrives(net.a, net.b)
        net.wire.cut = True
        net.sender.paused = True
        begin, last = time.monotonic(), 0.0
        while time.monotonic() - begin < BELIEVED + 15:
            before = net.passed_on(net.r)
            net.wire.outside.sendto(net.wire.data, net.wire.target)
            time.sleep(1)
            if net.passed_on(net.r) > before:
                last = time.monotonic() - begin
        log.info("the last one was passed on after %.0f s", last)
        check.greater(last, 20)
        check.greater(BELIEVED + 5, last)


def test_relay_is_gone(ctx: Test) -> None:
    """r is freed at a, while b is still there, over j."""
    with Net(ctx) as net:
        arrives(net.a, net.b)
        out, _ = net.a.cmd("info", net.b.name)
        check.is_in(f"now by udp4 over {net.r}:", out)
        net.sender.paused = True
        net.r.cmd("stop")
        net.b.cmd("add", "ConnectTo", net.j.name)
        net.b.cmd("reload")
        wait_for("r is gone", lambda: not field(net.a, net.r.name, "status") & 0x10)
        wait_for("b is back", lambda: field(net.a, net.b.name, "status") & 0x10 > 0, 30)
        net.a.cmd("purge")
        check.equals("", dump_line(net.a, net.r.name))
        out, _ = net.a.cmd("info", net.b.name)
        check.not_in("Lost, all our data", out)
        net.sender.paused = False
        arrives(net.a, net.b)
        out, _ = net.a.cmd("info", net.b.name)
        check.is_in("Lost, all our data, now by ", out)
        check.not_in(net.r.name, out)


def test_comes_back(ctx: Test) -> None:
    """Somebody returns a's packet for b to a."""
    with Net(ctx) as net:
        arrives(net.a, net.b)
        net.sender.paused = True
        time.sleep(1)
        skip, count = len(read_log(net.a)), net.wire.count
        assert net.wire.a
        net.wire.inside.sendto(net.wire.data, net.wire.a)
        time.sleep(2)
        check.equals(count, net.wire.count)
        check.equals(0, net.passed_on(net.a, skip))
        check.is_in("came back", read_log(net.a)[skip:])


run_cases(
    {
        "no connection with the sender": test_passes_on,
        "its probes stop": test_ends,
        "the relay is gone": test_relay_is_gone,
        "a packet comes back": test_comes_back,
    }
)
