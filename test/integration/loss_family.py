#!/usr/bin/env python3
"""Test that data leaves an address family that loses packets, if the other one is better.

r is in the middle of five neighbours. Each has both families, on a wire of its own, and UDP over
IPv6 goes first. r sends data to four of them, and passes data on to the fifth.

- leaves: IPv6 loses a fifth, IPv4 nothing: IPv4 it is. When IPv4 dies later, IPv6 must do.
  Its order is one of its own, with TCP between the two, and it has UDPKeepalive.
- passed: the same with data that r only passes on, to a neighbour whose own order is TCP first,
  so that it never believes r's UDP address.
- both: both lose half: a trial, and back. That is no reason to call one dead.
- dead: IPv4 does not answer at all: IPv6 stays, although it loses.
- good: IPv6 loses a little: no trial.

No data goes by TCP meanwhile. Needs root in a namespace of its own (`unshare -rn`, lo up),
/dev/net/tun, ip, nsenter and unshare; skipped otherwise.
"""

import fcntl
import os
import random
import re
import select
import shutil
import struct
import sys
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.netns import Net
from testlib.pathorder import (
    INIT_ORDER,
    Sender,
    arrives,
    drain,
    field,
    padded_packet,
    path_in_use,
)
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

if (
    os.geteuid() != 0
    or not os.access("/dev/net/tun", os.R_OK | os.W_OK)
    or not all(shutil.which(tool) for tool in ("ip", "nsenter", "unshare"))
):
    log.info("skipped: needs root in a namespace of its own, /dev/net/tun, ip, nsenter")
    sys.exit(EXIT_SKIP)

SIZE = 300
ON_WIRE = range(SIZE + 40, SIZE + 130)  # sealed, with its headers
VERDICT = 60  # a result takes 30 s and 200 packets


class Wire:
    """A tunnel device at each end, and between them UDP gets lost on its way from one to other,
    by the share of its address family."""

    def __init__(self, number: int, one: Net, other: Net) -> None:
        self.loses = {4: 0.0, 6: 0.0}
        self.seen = {4: 0, 6: 0}  # data that one has sent by UDP
        self.tcp = 0  # and by TCP
        self.udp4 = 0  # everything by UDP over IPv4, probes too
        self.dice = random.Random(number)
        self.ends = []
        for end, net in ((1, one), (2, other)):
            with net.inside():
                tun = os.open("/dev/net/tun", os.O_RDWR)
                fcntl.ioctl(
                    tun, 0x400454CA, struct.pack("16sH22x", b"w%d" % number, 0x1001)
                )
            net.run(
                f"ip addr add 10.77.{number}.{end}/24 dev w{number}",
                f"ip addr add fd77:{number}::{end}/64 dev w{number} nodad",
                f"ip link set w{number} up mtu 1500",
            )
            self.ends.append(tun)
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        one, other = self.ends
        while self.running:
            for tun in select.select(self.ends, [], [], 0.2)[0]:
                packet = os.read(tun, 65536)
                family = packet[0] >> 4
                protocol = packet[9] if family == 4 else packet[6]
                self.udp4 += tun == one and protocol == 17 and family == 4
                if tun == one and len(packet) in ON_WIRE:
                    if protocol == 17:
                        self.seen[family] += 1
                    elif protocol == 6:
                        self.tcp += 1
                if (
                    tun == one
                    and protocol == 17
                    and self.dice.random() < self.loses[family]
                ):
                    continue
                os.write(other if tun == one else one, packet)

    def stop(self) -> None:
        """Pull it out."""
        self.running = False
        self.thread.join()
        for tun in self.ends:
            os.close(tun)


class Feeder:
    """Gives a node a packet for each of these addresses, 50 times a second."""

    def __init__(self, src: str, targets: T.List[str]) -> None:
        self.sender = Sender(src, src)
        self.sender.paused = True
        self.packets = [padded_packet(src, dst, SIZE) for dst in targets]
        self.on = False
        for run in (self._run, lambda: drain(self.sender)):
            threading.Thread(target=run, daemon=True).start()

    def _run(self) -> None:
        while self.sender.running:
            for packet in self.packets if self.on else []:
                try:
                    self.sender.mine.send(packet)
                except OSError:
                    return
            time.sleep(0.02)


NAMES = ("leaves", "passed", "both", "dead", "good")
SHARES = {
    "leaves": (0.0, 0.2),
    "passed": (0.0, 0.2),
    "both": (0.5, 0.5),
    "dead": (1.0, 0.2),
    "good": (0.0, 0.01),
}


class Star:
    """r and its neighbours, and s behind r, which sends what r passes on."""

    def __init__(self, ctx: Test, nets: T.List[Net]) -> None:
        middle = nets[0]
        self.wires = {
            name: Wire(i, middle, nets[i]) for i, name in enumerate(("s", *NAMES), 1)
        }
        subnet = {name: f"10.98.{i}.1" for i, name in enumerate(("s", *NAMES), 1)}
        self.own = Feeder(
            "10.98.99.1", [subnet[name] for name in NAMES if name != "passed"]
        )
        self.passed_on = Feeder(subnet["s"], [subnet["passed"]])
        self.r = ctx.node(init=self.init("10.98.99.1", self.own))
        self.peers: T.Dict[str, Tinc] = {}
        with middle.inside():
            self.r.start()
        for i, name in enumerate(("s", *NAMES), 1):
            peer = ctx.node(
                init=self.init(subnet[name], self.passed_on if name == "s" else None)
            )
            if name == "passed":
                peer.cmd("set", "PathOrder", "tcp4,udp4,tcp6,udp6")
            cmd.exchange(self.r, peer)
            for node, about, end in ((peer, self.r, 1), (self.r, peer, 2)):
                node.cmd("del", f"{about}.Address", code=None)
                node.cmd("add", f"{about}.Address", f"10.77.{i}.{end}")
                node.cmd("add", f"{about}.Address", f"fd77:{i}::{end}")
            if name == "leaves":
                self.r.cmd("set", f"{peer}.PathOrder", "udp6,tcp6,udp4,tcp4")
                self.r.cmd("set", f"{peer}.UDPKeepalive", "10")
            peer.cmd("add", "ConnectTo", self.r.name)
            self.peers[name] = peer
        cmd.exchange(self.peers["s"], self.peers["passed"])
        for i, peer in enumerate(self.peers.values(), 1):
            with nets[i].inside():
                peer.start()

    @staticmethod
    def init(subnet: str, feeder: T.Optional[Feeder]) -> str:
        """The settings of a node."""
        device = (
            f"set DeviceType fd\nset Device {feeder.sender.path}\n"
            if feeder
            else "set DeviceType dummy\n"
        )
        return INIT_ORDER + device + f"set Port 655\nadd Subnet {subnet}/32\n"

    def path(self, name: str) -> str:
        """The way that data takes from r to this one."""
        return path_in_use(self.r, self.peers[name].name)

    def said(self, name: str) -> T.List[str]:
        """What r said about the loss on the way to this one."""
        node = self.peers[name].name
        return re.findall(
            rf"PathOrder: (udp[46] to {node} (?:loses|did not answer).*)",
            read_log(self.r),
        )

    def taken(self, name: str, seconds: float = 3) -> T.Dict[int, int]:
        """How much data goes by which family on the wire to this one."""
        before = dict(self.wires[name].seen)
        time.sleep(seconds)
        return {f: n - before[f] for f, n in self.wires[name].seen.items()}

    def stop(self) -> None:
        """No more data, no more wires."""
        for feeder in (self.own, self.passed_on):
            feeder.sender.stop()
        for wire in self.wires.values():
            wire.stop()


def run(star: Star) -> None:
    """All of them at the same time."""
    r, peers = star.r, star.peers
    for name, peer in peers.items():
        wait_for(
            f"{name} is there",
            lambda peer=peer: field(r, peer.name, "status") & 0x10 > 0,
        )
    star.own.on = star.passed_on.on = True
    for name in NAMES:
        wait_for(f"udp6 to {name}", lambda name=name: star.path(name) == "udp6")
    out, _ = r.cmd("dump", "connections")
    check.is_in(f"{peers['leaves']} at fd77:2::2 ", out)  # so tcp6 is up as well
    arrives(peers["s"], peers["passed"])
    check.greater(star.taken("passed")[6], 50)

    log.info("from now on the wires lose packets")
    for name, (four, six) in SHARES.items():
        star.wires[name].loses = {4: four, 6: six}
        star.wires[name].tcp = 0
    for name in ("leaves", "passed", "both", "dead"):
        wait_for(
            f"a trial for {name}", lambda name=name: len(star.said(name)) > 0, VERDICT
        )
    log.info("a reload in the middle of the trials, nothing has changed")
    time.sleep(3)
    r.cmd("reload")
    for name in ("leaves", "passed", "both", "dead"):
        wait_for(
            f"the end of it for {name}",
            lambda name=name: len(star.said(name)) > 1,
            VERDICT,
        )
    for name in NAMES:
        for line in star.said(name):
            log.info("%s: %s", name, line)

    for name, way, family in (
        ("leaves", "udp4", 4),
        ("passed", "udp4", 4),
        ("both", "udp6", 6),
        ("dead", "udp6", 6),
        ("good", "udp6", 6),
    ):
        check.equals(way, star.path(name))
        changes = star.wires[name].tcp
        taken = star.taken(name)
        log.info("%s: data by family %s, by TCP %d at a change", name, taken, changes)
        check.greater(taken[family], 100)
        check.equals(0, taken[10 - family])
        check.equals(changes, star.wires[name].tcp)
        # What r passes on goes by TCP at a change, until the first answer tells the size that fits
        check.greater(4 if name == "passed" else 1, changes)
    for name in ("leaves", "passed"):
        check.is_in("staying on udp4", star.said(name)[1])
    for name in ("both", "dead"):
        check.is_in("back to udp6", star.said(name)[1])
    check.equals([], star.said("good"))
    check.equals("tcp4", path_in_use(peers["passed"], r.name))
    check.not_in(f"PathOrder: udp6 to {peers['both']} is down", read_log(r))
    check.not_in(f"PathOrder: udp4 to {peers['both']} is down", read_log(r))

    log.info("a reload, nothing has changed")
    skip, before = len(read_log(r)), star.wires["leaves"].tcp
    r.cmd("reload")
    check.equals(0, star.taken("leaves", 5)[6])
    check.equals(before, star.wires["leaves"].tcp)
    check.not_in("PathOrder: data to", read_log(r)[skip:])

    log.info("the way it went to dies")
    star.wires["leaves"].loses[4] = 1
    wait_for("udp6 again", lambda: star.path("leaves") == "udp6", 40)
    check.equals(2, len(star.said("leaves")))
    arrives(r, peers["leaves"])

    log.info("a reload with a list for all nodes that has no udp4")
    check.equals("udp4", star.path("passed"))
    r.cmd("set", "PathOrder", "udp6,tcp6,tcp4")
    r.cmd("reload")
    wait_for("udp6 to passed", lambda: star.path("passed") == "udp6", 10)
    before = star.wires["passed"].udp4
    check.greater(star.taken("passed")[6], 100)
    check.equals(before, star.wires["passed"].udp4)


networks = [Net() for _ in range(len(NAMES) + 2)]
try:
    with Test("data leaves a family that loses") as context:
        lab = Star(context, networks)
        try:
            run(lab)
        finally:
            lab.stop()
finally:
    for network in networks:
        network.stop()
