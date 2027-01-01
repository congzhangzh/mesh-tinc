#!/usr/bin/env python3
"""Test the choice of a node in between for our own data (UDPRelay in its host file).

a, b and r are connected to j only. a sends data to b by UDP, over a wire that can lose packets, and it may
send the data to r instead if that is better: r passes on what is for b.

- lossy: the wire loses a fifth: over r. When r falls asleep, the data takes another way in time, and
  nothing is left of r when it is purged.
- not allowed: r would be better, but has no UDPRelay = yes: not one packet goes to it.
- too small: r would be better, but a's packets do not fit: not one goes to it.
- silent: the probes get through, the data does not: over r.
- two ports: r listens on two ports, and a reaches it by the second one, through a firewall that
  lets back in only what comes from there: over r, when the wire to b loses a fifth.
- far: a and b have no way of their own, and that over j is slow: over r, and nothing over j any more.
- near: the same, but the way over j is as fast: it stays.
"""

import os
import re
import signal
import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.lossywire import LossyWire
from testlib.pathorder import (
    Sender,
    arrives,
    black_hole,
    drain,
    dump_line,
    field,
    min_mtu,
    path_in_use,
    udp_confirmed,
)
from testlib.pin import held_ports, read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases_together

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryKeepaliveInterval 2
"""
SIZE = 300
CHOSEN = 110  # seconds: two results, and a minute without a direct way before the first trial
# Without any direct way the trial begins 74 s after a's start, and its result takes 30 to 40 s more: seen
# after 111 to 113 s. The wait begins some 3 s after a's start, so CHOSEN alone ends in the same second.
CHOSEN_FAR = CHOSEN + 20
ANOTHER_WAY = 20


class Net:  # pylint: disable=too-many-instance-attributes
    """The four of them."""

    def __init__(
        self,
        ctx: Test,
        direct: bool = True,
        allowed: bool = True,
        size: int = SIZE,
        two_ports: bool = False,
    ) -> None:
        self.holes: T.List[socket.socket] = []
        self.sender = Sender("10.98.1.1", "10.98.2.1", size)
        self.sender.paused = True
        self.sender.interval = 0.02
        threading.Thread(target=drain, args=(self.sender,), daemon=True).start()
        self.a = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {self.sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        dummy = INIT + "set DeviceType dummy\n"
        self.b = ctx.node(init=dummy + "add Subnet 10.98.2.1/32\n")
        self.r = ctx.node(init=dummy)
        self.j = ctx.node(init=dummy)
        self.j.start()
        for node in (self.a, self.b, self.r):
            cmd.exchange(node, self.j)
            node.cmd("add", "ConnectTo", self.j.name)
        self.b.start()
        with held_ports(2 if two_ports else 0) as ports:
            for port in ports:
                self.r.cmd("add", "BindToAddress", f"127.0.0.1 {port}")
            if ports:
                self.r.cmd("set", "Port", str(ports[0]))
            self.r.start()
        for node, to in ((self.a, self.b), (self.a, self.r), (self.r, self.b)):
            cmd.exchange(node, to)
        self.to_b = LossyWire(self.b.port, 0, 0, "127.0.0.1")
        self.to_j = LossyWire(self.j.port, 0, 0, "127.0.0.1")
        self.to_r = LossyWire(ports[1] if ports else self.r.port, 0, 0, "127.0.0.1")
        self.to_r.strict = two_ports
        if direct:
            self.a.cmd("set", f"{self.b}.UDPAddress", f"127.0.0.1 {self.to_b.port}")
        else:
            black_hole(self.a, self.b, self.holes)
            black_hole(self.b, self.a, self.holes)
        self.a.cmd("set", f"{self.j}.UDPAddress", f"127.0.0.1 {self.to_j.port}")
        self.a.cmd("set", f"{self.r}.UDPAddress", f"127.0.0.1 {self.to_r.port}")
        self.a.cmd("set", f"{self.r}.PathOrder", "udp4,tcp4")
        if allowed:
            self.a.cmd("set", f"{self.r}.UDPRelay", "yes")
        self.a.start()
        wait_for("a reaches b", lambda: field(self.a, self.b.name, "status") & 0x10 > 0)
        wait_for("a reaches r", lambda: field(self.a, self.r.name, "status") & 0x10 > 0)
        self.sender.paused = False
        arrives(self.a, self.b)
        used = self.b if direct else self.j
        wait_for("UDP", lambda: udp_confirmed(self.a, used.name))

    def over(self) -> str:
        """The next hop of a's data for b, as `tinc info` says."""
        out, _ = self.a.cmd("info", self.b.name)
        line = re.search(r"^Lost, all our data, now by \w+ over (\w+):", out, re.M)
        return line[1] if line else ""

    def chosen(self, seconds: float = CHOSEN) -> None:
        """a stays with the way over r after a trial."""
        words = f"Our data to {self.b} over {self.r}: "
        wait_for(
            "the choice",
            lambda: re.search(f"{words}.*; staying with", read_log(self.a)),
            seconds,
        )
        for line in re.findall(r"Our data to .*;.*", read_log(self.a)):
            log.info("%s", line)
        check.equals(self.r.name, self.over())
        check.equals(f"relay:{self.r}", path_in_use(self.a, self.b.name))

    def sent_over(self, node: Tinc, skip: int = 0) -> int:
        """How many packets for b a has handed to this node."""
        return len(
            re.findall(
                rf"Sending packet from {self.a} \([^)]*\) to {self.b} \([^)]*\) via {node} ",
                read_log(self.a)[skip:],
            )
        )

    def longest_gap(self, seconds: float) -> float:
        """How long nothing arrived at b, at most."""
        begin = last = time.monotonic()
        count, gap = field(self.b, self.a.name, "rx"), 0.0
        while time.monotonic() - begin < seconds:
            time.sleep(0.2)
            more = field(self.b, self.a.name, "rx")
            if more > count:
                count, last = more, time.monotonic()
            gap = max(gap, time.monotonic() - last)
        return gap

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.sender.stop()
        for wire in (self.to_b, self.to_j, self.to_r):
            wire.stop()
        for hole in self.holes:
            hole.close()


def test_lossy(ctx: Test) -> None:
    """Over r, until r is gone."""
    with Net(ctx) as net:
        net.to_b.share = 0.2
        net.chosen()
        net.to_b.data = 0
        time.sleep(5)
        check.equals(0, net.to_b.data)
        # Like a computer that falls asleep: it does not say goodbye
        pid = int(net.r.cmd("pid")[0])
        os.kill(pid, signal.SIGSTOP)
        try:
            gap = net.longest_gap(ANOTHER_WAY + 5)
        finally:
            os.kill(pid, signal.SIGCONT)
        log.info("r fell asleep: nothing arrived for %.1f s", gap)
        check.greater(ANOTHER_WAY, gap)
        check.equals(net.b.name, net.over())
        net.r.cmd("stop")
        wait_for("r is gone", lambda: not field(net.a, net.r.name, "status") & 0x10)
        net.a.cmd("purge")
        check.equals("", dump_line(net.a, net.r.name))
        arrives(net.a, net.b)


def test_two_ports(ctx: Test) -> None:
    """r answers from the port that a asks, or a never learns that r can be reached."""
    with Net(ctx, two_ports=True) as net:
        net.to_b.share = 0.2
        net.chosen()
        log.info("r: %d back, %d strays", net.to_r.returned, net.to_r.strays)
        check.greater(net.to_r.returned, 0)
        check.equals(0, net.to_r.strays)


def test_not_allowed(ctx: Test) -> None:
    """Nothing says that r may be used."""
    with Net(ctx, allowed=False) as net:
        net.to_b.share = 0.09
        time.sleep(CHOSEN)
        check.equals(net.b.name, net.over())
        check.equals(0, net.sent_over(net.r))
        check.not_in("; trying ", read_log(net.a))


def test_too_small(ctx: Test) -> None:
    """r answers, but a's packets are too large for the way to it."""
    with Net(ctx, size=1300) as net:
        net.to_r.data_size = range(1000, 65536)
        net.to_r.no_data = True
        net.to_b.share = 0.09
        time.sleep(CHOSEN)
        check.equals(True, udp_confirmed(net.a, net.r.name))
        check.greater(1000, min_mtu(net.a, net.r.name))
        check.greater(min_mtu(net.a, net.r.name), 900)
        check.equals(0, net.sent_over(net.r))
        check.equals(net.b.name, net.over())


def test_silent(ctx: Test) -> None:
    """Something on the way takes the probes for harmless, and nothing else."""
    with Net(ctx) as net:
        net.to_b.no_data = True
        net.chosen(CHOSEN + 40)  # a stream in one direction: only missing records tell
        check.is_in("nothing arrives; trying", read_log(net.a))


def test_far(ctx: Test, slow: float) -> None:
    """The way that the map says is slow, or not."""
    with Net(ctx, direct=False) as net:
        net.to_j.delay = [slow, slow]
        if slow:
            net.chosen(CHOSEN_FAR)
            skip = len(read_log(net.a))
            time.sleep(5)
            check.equals(0, net.sent_over(net.j, skip))
            check.greater(net.sent_over(net.r, skip), 100)
            return
        wait_for(
            "a trial",
            lambda: "back to the map's way" in read_log(net.a),
            CHOSEN_FAR,
        )
        check.not_in("staying with", read_log(net.a))


run_cases_together(
    {
        "lossy, then it is gone": test_lossy,
        "not allowed": test_not_allowed,
        "silent": test_silent,
        "too small": test_too_small,
        "two ports": test_two_ports,
        "far": lambda ctx: test_far(ctx, 0.15),
        "near": lambda ctx: test_far(ctx, 0),
    }
)
