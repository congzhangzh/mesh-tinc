#!/usr/bin/env python3
"""Test that a dead UDP way is left at once when the other node has moved, and a good one is not.

Three nodes connect to a hub: near, other and a phone. The hub and near send to the phone, other
sends to near.

- The phone goes to a network that lets no UDP through. The hub sees its connection move, the
  other node is told by the hub: both leave UDP within 3 and 4 seconds. Ten questions without an
  answer take 10 to 16.
- An answer that was still on its way, from the network before, does not bring UDP back.
- In a ring of four each passes one move on once, a new connection from the same address by
  nobody.
- With a PathOrder that is another rule's business.
- Other changes its address again and again. Each time it is told all edges: only other has moved.

Needs root in a namespace of its own (`unshare -rn`, lo up), iptables, tc, nsenter, ss and unshare;
skipped otherwise.
"""

import atexit
import os
import re
import shutil
import subprocess as subp
import sys
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.netns import Net
from testlib.pathorder import Sender, drain, field
from testlib.pin import (
    STATUS_UDP_CONFIRMED,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

IPTABLES = "/usr/sbin/iptables"
TRAFFIC = "/usr/sbin/tc"
MOVED = re.compile(r"(\S+) \(.*\) has moved")
GIVEN_UP = re.compile(
    r"UDP ping response from (\S+)|(\S+) \(.*\) has moved.*: no UDP to it"
)

if (
    not can_capture()
    or not all(os.path.exists(tool) for tool in (IPTABLES, TRAFFIC))
    or not all(shutil.which(tool) for tool in ("ip", "nsenter", "ss", "unshare"))
):
    log.info(
        "skipped: needs root in a namespace of its own, iptables, tc, ip, nsenter, ss and unshare"
    )
    sys.exit(EXIT_SKIP)


class Mesh:  # pylint: disable=too-many-instance-attributes
    """hub and near send to phone, other sends to near."""

    def __init__(
        self, ctx: Test, order: bool = False, init: str = "", ring: bool = False
    ) -> None:
        self.init = init
        self.road = Net()
        atexit.register(self.road.stop)
        self.nets: T.List[Net] = []
        self.senders: T.List[Sender] = []
        self.road.run("ip link add road type bridge", "ip link set road up")
        self.hub = self._node(ctx, 1, 3)
        self.near = self._node(ctx, 2, 3)
        self.phone = self._node(ctx, 3, 1)
        self.other = self._node(ctx, 4, 2)
        self.all = [self.hub, self.near, self.phone, self.other]
        if ring:
            self.last = self._node(ctx, 5, 0)
            self.all.append(self.last)
        self.address = {node: f"10.9.0.{i + 1}" for i, node in enumerate(self.all)}
        for i, node in enumerate(self.all):
            for peer in self.all[i + 1 :]:
                cmd.exchange(node, peer)
        for node in self.all[1:]:
            node.cmd("set", f"{self.hub}.Address", "10.9.0.1")
            if not ring or node != self.other:
                node.cmd("add", "ConnectTo", self.hub.name)
        if ring:
            for one, two in ((self.other, self.near), (self.last, self.other)):
                i = self.all.index(two) + 1
                one.cmd("set", f"{two}.Address", f"10.9.0.{i}")
                one.cmd("add", "ConnectTo", two.name)
        for node in self.all:
            for peer in self.all:
                if node == peer:
                    continue
                # Else it is the time that a login takes, in ms: one that took a little longer is
                # news of the edge, and passed on
                node.cmd("set", f"{peer}.Weight", "10")
                if not order:
                    node.cmd("set", f"{peer}.UDPKeepalive", "20")
        for node in self.all:
            self.start(node)

    def _node(self, ctx: Test, number: int, sends_to: int) -> Tinc:
        net = Net()
        self.road.run(
            f"ip link add to{number} type veth peer name eth0 netns {net.keeper.pid}",
            f"ip link set to{number} master road",
            f"ip link set to{number} up",
        )
        net.run(f"ip addr add 10.9.0.{number}/24 dev eth0", "ip link set eth0 up")
        with net.inside(), open(
            "/proc/sys/net/ipv4/conf/eth0/promote_secondaries", "w", encoding="utf-8"
        ) as setting:
            setting.write("1")  # else the old address takes the new one with it
        self.nets.append(net)
        atexit.register(net.stop)  # also if the rest of this fails
        device = "set DeviceType dummy"
        if sends_to:
            sender = Sender(f"10.98.{number}.1", f"10.98.{sends_to}.1")
            sender.interval = 0.05
            self.senders.append(sender)
            threading.Thread(target=drain, args=(sender,), daemon=True).start()
            device = f"set DeviceType fd\nset Device {sender.path}"
        return ctx.node(
            init=f"set Port 655\nset AutoConnect no\nset LogLevel 5\n{device}\n"
            f"add Subnet 10.98.{number}.1/32\n{self.init}"
        )

    def start(self, node: Tinc) -> None:
        """Start it in its own network."""
        with self.nets[self.all.index(node)].inside():
            node.cmd("start", "--logfile", node.sub("log"))

    def by_udp(self, node: Tinc) -> bool:
        """Does node send to the phone by UDP?"""
        return bool(node_info(node, self.phone.name)[2] & STATUS_UDP_CONFIRMED)

    def settle(self) -> None:
        """Wait until all data goes by UDP."""
        for node in (self.hub, self.near):
            wait_for(f"UDP from {node}", lambda n=node: self.by_udp(n))
            wait_for("data", lambda n=node: field(self.phone, n.name, "rx") > 20)
        time.sleep(3)

    def move(self, node: Tinc, address: str, udp: bool = True) -> None:
        """This node is in another network now, which lets UDP through or not."""
        net = self.nets[self.all.index(node)]
        if not udp:
            for chain in ("INPUT", "OUTPUT"):
                net.run(f"{IPTABLES} -A {chain} -p udp -j DROP")
        net.run(f"ip addr add {address}/24 dev eth0")
        net.run(f"ip addr del {self.address[node]}/24 dev eth0")
        self.address[node] = address

    def dial_again(self) -> None:
        """The phone's connection is dead, its address is what it was."""
        net = self.nets[2]
        ss = f"nsenter -t {net.keeper.pid} -n ss -Htn state established dst 10.9.0.1"
        lines = subp.check_output(ss.split(), encoding="utf-8").splitlines()
        assert lines
        for line in lines:
            port = line.split()[2].rsplit(":", 1)[1]
            net.run(f"{IPTABLES} -A OUTPUT -p tcp --sport {port} -j DROP")
        self.phone.cmd("retry")

    def gaps(self, seconds: float) -> T.List[float]:
        """How long nothing arrived at the phone from the hub and from near, at most."""
        names = [self.hub.name, self.near.name]
        begin = time.monotonic()
        last, gap = [begin, begin], [0.0, 0.0]
        count = [field(self.phone, name, "rx") for name in names]
        while time.monotonic() - begin < seconds:
            time.sleep(0.05)
            for i, name in enumerate(names):
                more, at = field(self.phone, name, "rx"), time.monotonic()
                gap[i] = max(gap[i], at - last[i])
                if more > count[i]:
                    count[i], last[i] = more, at
        return gap

    def moves(self, node: Tinc, skip: int = 0) -> T.List[str]:
        """Who has moved, by node's log."""
        return MOVED.findall(read_log(node)[skip:])

    def stop(self) -> None:
        """Its end."""
        for node in reversed(self.all):
            node.cmd("stop")
        for sender in self.senders:
            sender.stop()
        for net in (*self.nets, self.road):
            net.stop()


def test_dead_way(ctx: Test) -> None:
    """The phone goes where no UDP gets through."""
    mesh = Mesh(ctx)
    try:
        mesh.settle()
        mesh.move(mesh.phone, "10.9.0.33", udp=False)
        gap = mesh.gaps(18)
        log.info("nothing arrived for %.2f s from the hub, %.2f s from near", *gap)
        check.greater(3.0, gap[0])
        check.greater(4.0, gap[1])
        for node in (mesh.hub, mesh.near):
            check.equals(False, mesh.by_udp(node))
            check.equals({mesh.phone.name}, set(mesh.moves(node)))
    finally:
        mesh.stop()


def test_late_answer(ctx: Test) -> None:
    """UDP from the phone takes a second: what it sent before it moved arrives afterwards."""
    mesh = Mesh(ctx, init="set UDPDiscoveryKeepaliveInterval 1\n")
    try:
        mesh.nets[2].run(
            f"{TRAFFIC} qdisc add dev eth0 root handle 1: prio bands 4",
            f"{TRAFFIC} qdisc add dev eth0 parent 1:4 netem delay 1000ms",
            f"{TRAFFIC} filter add dev eth0 parent 1: protocol ip u32 match "
            "ip protocol 17 0xff flowid 1:4",
        )
        mesh.settle()
        skip = len(read_log(mesh.hub))
        mesh.move(mesh.phone, "10.9.0.33", udp=False)
        gap = mesh.gaps(8)
        log.info("nothing arrived for %.2f s from the hub", gap[0])
        check.greater(3.0, gap[0])
        check.equals(False, mesh.by_udp(mesh.hub))
        after = read_log(mesh.hub)[skip:].partition(" has moved")[2]
        check.is_in("not to a question we asked on this line", after)
    finally:
        mesh.stop()


def test_sit_still(ctx: Test) -> None:
    """Other connects anew ten times from another address and is started again three times."""
    mesh = Mesh(ctx)
    try:
        mesh.settle()
        wait_for(
            "UDP from other",
            lambda: bool(
                node_info(mesh.other, mesh.near.name)[2] & STATUS_UDP_CONFIRMED
            ),
        )
        skip = {node: len(read_log(node)) for node in mesh.all}
        for i in range(10):
            mesh.move(mesh.other, f"10.9.0.{44 if i % 2 else 45}")
            time.sleep(3)
        for node in mesh.all:
            moved = mesh.moves(node, skip[node])
            log.info("%s: %d times somebody has moved", node, len(moved))
            check.equals(set() if node == mesh.other else {mesh.other.name}, set(moved))
        check.equals(10, len(mesh.moves(mesh.hub, skip[mesh.hub])))
        again = {node: len(read_log(node)) for node in mesh.all}
        for _ in range(3):
            mesh.other.cmd("stop")
            mesh.other.cmd("set", "DeviceType", "dummy")  # its sender serves only once
            mesh.start(mesh.other)
            time.sleep(4)
            name = f"{mesh.other} ("
            check.is_in(
                f"Connection with {name}", read_log(mesh.hub)[again[mesh.hub] :]
            )
        for node in mesh.all:
            check.equals([], mesh.moves(node, again[node]))
        for node in (mesh.hub, mesh.near, mesh.phone):
            left = GIVEN_UP.findall(read_log(node)[skip[node] :])
            log.info("%s gave UDP up: %s", node, left)
            check.equals(set(), {a or b for a, b in left} - {mesh.other.name})
        for node in (mesh.hub, mesh.near):
            check.equals(True, mesh.by_udp(node))
    finally:
        mesh.stop()


def test_messages(ctx: Test) -> None:
    """hub, near, other and last are a ring: each passes a move on once, nothing else."""
    mesh = Mesh(ctx, ring=True)
    try:
        mesh.settle()
        ring = [mesh.hub, mesh.near, mesh.other, mesh.last]
        for address, wanted in (("10.9.0.33", [0, 1, 1, 1]), ("", [0, 0, 0, 0])):
            skip = {node: len(read_log(node)) for node in ring}
            if address:
                mesh.move(mesh.phone, address)
            else:
                mesh.dial_again()
            time.sleep(4)
            lines = {node: read_log(node)[skip[node] :] for node in ring}
            check.is_in(f"The meta connection with {mesh.phone} moves", lines[mesh.hub])
            edge = rf"Forwarding ADD_EDGE from \S+ \(.*?\): 12 \S+ {mesh.hub} {mesh.phone} "
            passed_on = [len(re.findall(edge, lines[node])) for node in ring]
            sent = len(
                re.findall(
                    rf"Sending ADD_EDGE to everyone .*: 12 \S+ {mesh.hub} {mesh.phone} ",
                    lines[mesh.hub],
                )
            )
            log.info("told by the hub %d times, passed on %s", sent, passed_on)
            check.equals(wanted, passed_on)
            check.equals(1, sent)
    finally:
        mesh.stop()


def test_order(ctx: Test) -> None:
    """With the default PathOrder nothing is new."""
    mesh = Mesh(ctx, order=True)
    try:
        mesh.settle()
        mesh.move(mesh.phone, "10.9.0.33", udp=False)
        log.info(
            "nothing arrived for %.2f s from the hub, %.2f s from near", *mesh.gaps(8)
        )
        for node in mesh.all:
            check.equals([], mesh.moves(node))
    finally:
        mesh.stop()


ONLY = os.environ.get("ONLY", "")  # one case, to try it by hand

for title, case in (
    ("others sit still", test_sit_still),
    ("the phone goes where no UDP gets through", test_dead_way),
    ("an answer from before comes late", test_late_answer),
    ("one move, passed on once", test_messages),
    ("PathOrder has its own rule", test_order),
):
    if ONLY in title:
        with Test(title) as context:
            case(context)
