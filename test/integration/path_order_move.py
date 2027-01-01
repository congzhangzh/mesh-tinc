#!/usr/bin/env python3
"""Test PathOrder when a node changes its network: it comes home, and it leaves home.

Four networks: h on the internet, a at home behind a router, b (a laptop) on the internet first.
a and b connect to h only, a sends to b.

- b comes home while nobody sends anything. a's first packet comes later. Then a's data goes
  straight to b's address at home soon, without the wait for the next re-check (60 s).
- b leaves home while a sends: a's data goes to b's address on the internet, as soon. Meanwhile
  it goes over h, and not to the address at home where nobody is any more: the gap is short.

Needs root in a namespace of its own (`unshare -rn`, lo up), iptables, nsenter and unshare;
skipped otherwise.
"""

import ctypes
import os
import shutil
import subprocess as subp
import sys
import time
import typing as T
from contextlib import contextmanager

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import INIT_ORDER, Sender, dump_line, field, path_in_use
from testlib.pin import stop_on_sigterm, wait_for, wait_script
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

IPTABLES = "/usr/sbin/iptables"
CLONE_NEWNET = 0x40000000

if (
    not can_capture()
    or not os.path.exists(IPTABLES)
    or not all(shutil.which(tool) for tool in ("ip", "nsenter", "unshare"))
):
    log.info(
        "skipped: needs root in a namespace of its own, iptables, ip, nsenter and unshare"
    )
    sys.exit(EXIT_SKIP)

HUB = "198.51.100.1"
AT_HOME = "192.168.1.20"
OUTSIDE = "203.0.113.6"
SOON = 10
GAP = 1.2  # seconds: to notice it, to ask, and a busy machine; it was 1.7 before
LIBC = ctypes.CDLL(None, use_errno=True)


class Net:
    """A network of its own, as long as its process lives."""

    def __init__(self) -> None:
        # pylint: disable=consider-using-with
        self.keeper = subp.Popen(
            ["unshare", "-n", "sh", "-c", "echo; exec sleep 600"], stdout=subp.PIPE
        )
        assert self.keeper.stdout
        self.keeper.stdout.readline()  # it is in there now
        self.pid = str(self.keeper.pid)
        self.run("ip link set lo up")

    def run(self, *lines: str) -> None:
        """Run these commands in it."""
        for line in lines:
            subp.run(["nsenter", "-t", self.pid, "-n", *line.split()], check=True)

    @contextmanager
    def inside(self) -> T.Iterator[None]:
        """What is started meanwhile runs in it."""
        with open("/proc/thread-self/ns/net", "rb") as back, open(
            f"/proc/{self.pid}/ns/net", "rb"
        ) as net:
            assert LIBC.setns(net.fileno(), CLONE_NEWNET) == 0, os.strerror(
                ctypes.get_errno()
            )
            try:
                yield
            finally:
                assert LIBC.setns(back.fileno(), CLONE_NEWNET) == 0

    def cable(self, dev: str, other: "Net", other_dev: str) -> None:
        """Connect two networks."""
        self.run(
            f"ip link add {dev} type veth peer name {other_dev} netns {other.pid}",
            f"ip link set {dev} up",
        )
        other.run(f"ip link set {other_dev} up")

    def stop(self) -> None:
        """Its end."""
        self.keeper.kill()
        self.keeper.wait()


def build(internet: Net, router: Net, desk: Net, laptop: Net) -> None:
    """The cables, the addresses and the router at home."""
    internet.cable("to-home", router, "out")
    internet.cable("to-laptop", laptop, "outside")
    router.cable("lan1", desk, "eth0")
    router.cable("lan2", laptop, "home")
    internet.run(
        f"ip addr add {HUB}/32 dev lo",
        "ip addr add 203.0.113.1/30 dev to-home",
        "ip addr add 203.0.113.5/30 dev to-laptop",
    )
    router.run(
        "ip link add lan type bridge",
        "ip link set lan1 master lan",
        "ip link set lan2 master lan",
        "ip link set lan up",
        "ip addr add 192.168.1.1/24 dev lan",
        "ip addr add 203.0.113.2/30 dev out",
        "ip route add default via 203.0.113.1",
        f"{IPTABLES} -t nat -A POSTROUTING -o out -j MASQUERADE",
        f"{IPTABLES} -A INPUT -p udp -j DROP",
    )
    for net in (internet, router):
        with net.inside(), open(
            "/proc/sys/net/ipv4/ip_forward", "w", encoding="utf-8"
        ) as forward:
            forward.write("1")
    desk.run(
        "ip addr add 192.168.1.11/24 dev eth0", "ip route add default via 192.168.1.1"
    )


def move(laptop: Net, home: bool) -> None:
    """The laptop's cable is pulled here and plugged in there."""
    old, new, addr, router = (
        ("outside", "home", f"{AT_HOME}/24", "192.168.1.1")
        if home
        else ("home", "outside", f"{OUTSIDE}/30", "203.0.113.5")
    )
    laptop.run(
        f"ip addr flush dev {old}",
        f"ip link set {old} down",
        f"ip link set {new} up",
        f"ip addr add {addr} dev {new}",
        f"ip route add default via {router}",
    )


def goes_to(a: Tinc, b: Tinc, address: str) -> bool:
    """a's data goes straight to b at this address."""
    return path_in_use(a, b.name) == "udp4" and f" at {address} port " in dump_line(
        a, b.name
    )


def longest_gap(at: Tinc, source: Tinc, seconds: float) -> float:
    """How long nothing of source's data arrived, at most."""
    begin = last = time.monotonic()
    count, gap = field(at, source.name, "rx"), 0.0
    while time.monotonic() - begin < seconds:
        time.sleep(0.05)
        more = field(at, source.name, "rx")
        if more > count:
            count, last = more, time.monotonic()
        gap = max(gap, time.monotonic() - last)
    return gap


def run(ctx: Test, internet: Net, desk: Net, laptop: Net) -> None:
    """The laptop comes home and leaves again."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    try:
        h = ctx.node(init=INIT_ORDER + f"set Address {HUB}\n")
        b = ctx.node(
            init=INIT_ORDER + "set DeviceType dummy\nadd Subnet 10.98.2.1/32\n"
        )
        a = ctx.node(
            init=INIT_ORDER
            + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        move(laptop, home=False)
        with internet.inside():
            h.start()
        for one, other in ((a, h), (b, h), (a, b)):
            cmd.exchange(one, other)
        for one, other, net in ((b, a, laptop), (a, b, desk)):
            one.cmd("del", f"{other}.Address", code=None)
            one.cmd("add", "ConnectTo", h.name)
            one.add_script(h.script_up)
            with net.inside():
                one.start()
            wait_script(one, h.script_up)
        wait_for(
            "a straight way over the internet", lambda: goes_to(a, b, OUTSIDE), SOON
        )

        log.info("the laptop comes home, and nobody sends anything")
        sender.paused = True
        time.sleep(12)
        move(laptop, home=True)
        time.sleep(8)
        sender.paused = False
        wait_for("the straight way at home", lambda: goes_to(a, b, AT_HOME), SOON)

        log.info("the laptop leaves home while a sends")
        move(laptop, home=False)
        gap = longest_gap(b, a, SOON)
        log.info("nothing arrived for %.2f s", gap)
        wait_for(
            "the straight way over the internet again",
            lambda: goes_to(a, b, OUTSIDE),
            SOON,
        )
        check.greater(GAP, gap)
    finally:
        sender.stop()


nets = [Net() for _ in range(4)]
try:
    build(*nets)
    with Test("a node comes home and leaves home") as context:
        run(context, nets[0], nets[2], nets[3])
finally:
    for one_net in nets:
        one_net.stop()
