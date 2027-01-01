#!/usr/bin/env python3
"""Test that a TCP connection survives a way that swallows the data (see relay_choice.py).

A TCP that hears nothing nearly stops: after a few seconds there are only single packets, further and further
apart. They must be enough to see that nothing arrives, although tinc's own probes do. a and b have a real
network stack each; a's packets for b go directly at first, and r is allowed to pass them on.

- upload: a sends to b, and a's direct way dies.
- download: b sends to a, and a's direct way dies: what a acknowledges gets lost.
- dead stop: the direct way loses some, but what a gives r to pass on gets lost: back after the trial.

Needs root in a namespace of its own (`unshare -rn`, lo up), /dev/net/tun, ip, nsenter and unshare; skipped
otherwise.
"""

import array
import fcntl
import os
import shutil
import socket
import struct
import sys
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.lossywire import LossyWire
from testlib.netns import Net
from testlib.pathorder import field, udp_confirmed
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases_together

stop_on_sigterm()

if (
    os.geteuid() != 0
    or not os.access("/dev/net/tun", os.R_OK | os.W_OK)
    or not all(shutil.which(tool) for tool in ("ip", "nsenter", "unshare"))
):
    log.info("skipped: needs root in a namespace of its own, /dev/net/tun, ip, nsenter")
    sys.exit(EXIT_SKIP)

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryKeepaliveInterval 2
"""
# Sealed. Probes are smaller, or as large as the way takes; the VPN's own packets are not.
DATA = range(60, 1500)
RATE = 40  # writes of a kilobyte per second
FLOWS_AGAIN = 90  # seconds: 30 to see it, 15 for r's MTU, and then TCP must try again


class Device:
    """A tun device in a network of its own, for a node outside of it."""

    def __init__(self, net: Net, own: str) -> None:
        self.net, self.own = net, own
        with net.inside():
            self.tun = os.open("/dev/net/tun", os.O_RDWR)
            fcntl.ioctl(self.tun, 0x400454CA, struct.pack("16sH22x", b"vpn", 0x1001))
        net.run(f"ip addr add {own}/16 dev vpn", "ip link set vpn up mtu 1400")
        self.path = f"\0{os.getpid()}.{own}"
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix.bind(self.path)
        self.unix.listen(1)
        threading.Thread(target=self._hand_over, daemon=True).start()

    def _hand_over(self) -> None:
        conn, _ = self.unix.accept()
        with conn:
            fds = array.array("i", [self.tun])
            conn.sendmsg([b" "], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])

    def init(self) -> str:
        """The settings of its node."""
        return f"set DeviceType fd\nset Device @{self.path[1:]}\nadd Subnet {self.own}/32\n"

    def stop(self) -> None:
        """Close it."""
        self.unix.close()
        os.close(self.tun)


class Transfer:
    """One TCP connection: src sends dst a steady stream."""

    def __init__(self, src: Device, dst: Device) -> None:
        with dst.net.inside():
            listener = socket.create_server((dst.own, 7000))
        with src.net.inside():
            self.out = socket.create_connection((dst.own, 7000), 20)
        self.into, _ = listener.accept()
        listener.close()
        self.got = 0
        self.last = time.monotonic()
        self.running = True
        for run in (self._send, self._receive):
            threading.Thread(target=run, daemon=True).start()

    def _send(self) -> None:
        self.out.settimeout(1)
        while self.running:
            try:
                self.out.send(b"x" * 1024)
            except socket.timeout:
                pass
            except OSError:
                return
            time.sleep(1 / RATE)

    def _receive(self) -> None:
        while self.running:
            try:
                data = self.into.recv(65536)
            except OSError:
                return
            if not data:
                return
            self.got += len(data)
            self.last = time.monotonic()

    def longest_gap(self, seconds: float, enough: float = 10) -> float:
        """How long nothing came, at most. Returns when it has been over for a while."""
        begin, gap, ended = time.monotonic(), 0.0, 0.0
        while time.monotonic() - begin < seconds:
            time.sleep(0.1)
            silent = time.monotonic() - self.last
            if silent > 3:
                gap, ended = max(gap, silent), time.monotonic()
            if ended and time.monotonic() - ended > enough:
                break
        return gap

    def stop(self) -> None:
        """Close it."""
        self.running = False
        for sock in (self.out, self.into):
            sock.close()


class Family:  # pylint: disable=too-many-instance-attributes
    """a, b and r are connected to j. The wires are on a's ways to b and to r."""

    def __init__(self, ctx: Test) -> None:
        self.nets = [Net(), Net()]
        self.devices = [
            Device(net, f"10.98.0.{i}") for i, net in enumerate(self.nets, 1)
        ]
        self.a, self.b = (ctx.node(init=INIT + dev.init()) for dev in self.devices)
        self.r, self.j = (
            ctx.node(init=INIT + "set DeviceType dummy\n") for _ in range(2)
        )
        self.j.start()
        for node in (self.a, self.b, self.r):
            cmd.exchange(node, self.j)
            node.cmd("add", "ConnectTo", self.j.name)
        self.b.start()
        self.r.start()
        for node, to in ((self.a, self.b), (self.a, self.r), (self.r, self.b)):
            cmd.exchange(node, to)
        self.to_b = self.wire(self.b)
        self.to_r = self.wire(self.r)
        self.a.cmd("set", f"{self.r}.PathOrder", "udp4,tcp4")
        self.a.cmd("set", f"{self.r}.UDPRelay", "yes")
        self.a.start()
        for node in (self.b, self.r):
            wait_for(
                "a reaches them",
                lambda node=node: field(self.a, node.name, "status") & 0x10 > 0,
            )

    def wire(self, node: Tinc) -> LossyWire:
        """From a to this one."""
        wire = LossyWire(node.port, 0, 0, "127.0.0.1")
        wire.data_size = DATA
        self.a.cmd("set", f"{node}.UDPAddress", f"127.0.0.1 {wire.port}")
        return wire

    def transfer(self, back: bool) -> Transfer:
        """It runs, by UDP, and a has had a record about it."""
        ends = self.devices[::-1] if back else self.devices
        transfer = Transfer(*ends)
        wait_for("UDP", lambda: udp_confirmed(self.a, self.b.name))
        time.sleep(25)
        assert transfer.got > 10 * RATE * 1024
        return transfer

    def said(self) -> str:
        """What a said about its way to b."""
        lines = [
            line
            for line in read_log(self.a).splitlines()
            if f"Our data to {self.b} " in line and "; " in line
        ]
        for line in lines:
            log.info("%s", line)
        return "\n".join(lines)

    def __enter__(self) -> "Family":
        return self

    def __exit__(self, *_: T.Any) -> None:
        for wire in (self.to_b, self.to_r):
            wire.stop()
        for dev in self.devices:
            dev.stop()
        for net in self.nets:
            net.stop()


def test_way_dies(ctx: Test, back: bool) -> None:
    """The direction from a to b, and the probes on it are still answered."""
    with Family(ctx) as family:
        transfer = family.transfer(back)
        family.to_b.no_data = True
        gap = transfer.longest_gap(120)
        # Not only the one packet that TCP has tried
        before = transfer.got
        time.sleep(10)
        flows = transfer.got - before
        transfer.stop()
        said = family.said()
        log.info("nothing came for %.1f s, then %d kB in 10 s", gap, flows / 1024)
        check.greater(flows, 5 * RATE * 1024)
        check.greater(gap, 5)
        check.is_in("nothing arrives; trying the way over", said)
        check.greater(FLOWS_AGAIN, gap)
        check.equals(True, udp_confirmed(family.a, family.b.name))


def test_dead_stop(ctx: Test) -> None:
    """A trial of a way that swallows everything."""
    with Family(ctx) as family:
        transfer = family.transfer(False)
        family.to_b.share = 0.08
        fits = f"Fixing MTU of {family.r} "
        wait_for("r's MTU", lambda: fits in read_log(family.a), 120)
        family.to_r.no_data = True
        words = f"over {family.r}: nothing arrives; back to"
        wait_for("the end of a trial", lambda: words in read_log(family.a), 120)
        gap = max(time.monotonic() - transfer.last, transfer.longest_gap(40, 5))
        transfer.stop()
        family.said()
        log.info("nothing came for %.1f s", gap)
        check.greater(60, gap)


def begin_quietly(family: Family) -> None:
    """a knows the size that b's direct way takes: before that, its data goes over j. It has sent too
    little for a record. Now that way dies, and all is quiet, but not so long that a forgets it.
    """
    a, b = family.devices
    with b.net.inside():
        there = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        there.bind((b.own, 7000))
    with a.net.inside():
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(45):
        out.sendto(b"x", (b.own, 7000))
        time.sleep(0.35)
        if f"Fixing MTU of {family.b} " in read_log(family.a):
            break
    else:
        raise RuntimeError("no MTU")
    out.close()
    there.close()
    family.to_b.no_data = True
    time.sleep(15)


def test_first_connect(ctx: Test) -> None:
    """Like ssh to a computer that we have not talked to yet."""
    with Family(ctx) as family:
        begin_quietly(family)
        a, b = family.devices
        with b.net.inside():
            listener = socket.create_server((b.own, 7001))
        begin = time.monotonic()
        with a.net.inside():
            conn = socket.create_connection((b.own, 7001), 130)
        took = time.monotonic() - begin
        family.said()
        log.info("connected after %.1f s", took)
        check.greater(took, 10)
        check.greater(75, took)
        # Nobody types for a while. The trial ends meanwhile, and that one answer was enough.
        words = f"Our data to {family.b} over {family.r}: no result; staying with"
        wait_for("the end of the trial", lambda: words in read_log(family.a), 130)
        there, _ = listener.accept()
        for one, other in ((there, conn), (conn, there)):
            other.settimeout(3)
            one.sendall(b"hello")
            check.equals(b"hello", other.recv(100))
        for sock in (conn, there, listener):
            sock.close()


def test_trickle(ctx: Test) -> None:
    """One packet in 5 s that nobody answers: a trial over r, and no more."""
    with Family(ctx) as family:
        begin_quietly(family)
        family.to_b.no_data = False
        a, b = family.devices
        with b.net.inside():
            there = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            there.bind((b.own, 7001))
        with a.net.inside():
            out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        skip = len(read_log(family.a))
        for _ in range(30):
            out.sendto(b"x", (b.own, 7001))
            time.sleep(5)
        lines = family.said().splitlines()
        check.equals(2, len(lines))
        check.is_in(f"no answer; trying the way over {family.r}", lines[0])
        check.is_in("nothing arrives; back to the map's way", lines[1])
        data = f"Sending packet from {family.a} "
        for line in read_log(family.a)[skip:].splitlines():
            if data in line and f" to {family.b} " in line:
                check.not_in(f"via {family.j} ", line)
        there.setblocking(False)
        for _ in range(30):
            there.recv(100)
        out.close()
        there.close()


run_cases_together(
    {
        "upload": lambda ctx: test_way_dies(ctx, False),
        "download": lambda ctx: test_way_dies(ctx, True),
        "dead stop": test_dead_stop,
        "first connect": test_first_connect,
        "trickle": test_trickle,
    }
)
