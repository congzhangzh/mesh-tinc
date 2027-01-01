#!/usr/bin/env python3
"""Test that data leaves a direct connection that is dead, when the other end is back by another way.

p, a phone, has connections with j and s, by TCP only. A steady stream goes each way between p and s. The
network of p changes: its connection with s ends, for p. s hears nothing of it, and p cannot reach s directly
any more. But p is still at j, or there again, and says there that its connection with s is gone. What s sends
must go over j at once, and not into the dead connection until s has asked there for a sign of life: that can
take more than a minute.

- dead: as above, p has PathOrder = tcp4. Later p can reach s again, and the data goes directly again.
- TCPOnly: the same with TCPOnly = yes at p. Then there is no key for the data yet, as long as it goes directly.
- new: s has closed the dead connection, too, and now it is s that dials, by a slow line. The data goes to the new
  connection from the moment it is ready at s, not only when p's word of it has come, one round trip later.
- slow: a direct connection that is only slow stays in use.

Needs root in a namespace of its own (`unshare -rn`, lo up), /dev/net/tun, ip, nsenter and unshare; skipped
otherwise.
"""

import array
import fcntl
import os
import queue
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
from testlib.netns import Net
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
"""
LIMIT = 3  # seconds without data
HIDDEN = "127.0.0.2"  # here p listens


class Line:
    """The TCP connections to a node go through here."""

    def __init__(self, host: str, port: int) -> None:
        self.target = (host, port)
        self.dead = False
        self.delay = 0.0  # seconds, each way
        self.fronts: T.List[socket.socket] = []
        self.backs: T.List[socket.socket] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self.listener.getsockname()[1])
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                front, _ = self.listener.accept()
            except OSError:
                return
            self.fronts.append(front)
            if self.dead:  # p hears nothing, s is not told
                continue
            back = socket.create_connection(self.target)
            self.backs.append(back)
            for src, dst in ((front, back), (back, front)):
                late: T.Any = queue.Queue()
                threading.Thread(
                    target=self._take, args=(src, late), daemon=True
                ).start()
                threading.Thread(
                    target=self._give, args=(late, dst), daemon=True
                ).start()

    def _take(self, src: socket.socket, late: T.Any) -> None:
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                return
            if self.dead:  # not read any more: also its end is not told
                return
            late.put((time.monotonic() + self.delay, data))
            if not data:
                return

    def _give(self, late: T.Any, dst: socket.socket) -> None:
        while True:
            due, data = late.get()
            time.sleep(max(0, due - time.monotonic()))
            if self.dead:
                return
            try:
                if not data:
                    dst.shutdown(socket.SHUT_WR)
                    return
                dst.sendall(data)
            except OSError:
                return

    def cut(self) -> None:
        """p's connections end. s is not told."""
        self.dead = True
        for front in self.fronts:
            try:
                front.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            front.close()
        self.fronts.clear()

    def mend(self) -> None:
        """New connections get through again."""
        self.dead = False
        for front in self.fronts:
            front.close()
        self.fronts.clear()

    def stop(self) -> None:
        """Its end."""
        self.dead = True
        for sock in (self.listener, *self.fronts, *self.backs):
            sock.close()


class Device:
    """A tun device in a network of its own, for a node outside of it."""

    def __init__(self, own: str) -> None:
        self.net, self.own = Net(), own
        with self.net.inside():
            self.tun = os.open("/dev/net/tun", os.O_RDWR)
            fcntl.ioctl(self.tun, 0x400454CA, struct.pack("16sH22x", b"vpn", 0x1001))
        self.net.run(f"ip addr add {own}/16 dev vpn", "ip link set vpn up mtu 1400")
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
        self.net.stop()


class Stream:
    """One TCP connection, src sends dst numbers. dst sees when they come, and that none is missing or twice there."""

    def __init__(self, src: Device, dst: Device) -> None:
        with dst.net.inside():
            listener = socket.create_server((dst.own, 7000))
        with src.net.inside():
            self.out = socket.create_connection((dst.own, 7000), 20)
        self.into, _ = listener.accept()
        listener.close()
        self.got = 0
        self.wrong = False
        self.times = [time.monotonic()]
        for run in (self._send, self._receive):
            threading.Thread(target=run, daemon=True).start()

    def _send(self) -> None:
        number = 0
        try:
            while True:
                self.out.sendall(
                    b"".join(struct.pack("!Q", number + i) for i in range(128))
                )
                number += 128
                time.sleep(0.025)
        except OSError:
            return

    def _receive(self) -> None:
        rest, number = b"", 0
        while True:
            try:
                data = self.into.recv(65536)
            except OSError:
                return
            if not data:
                return
            self.times.append(time.monotonic())
            self.got += len(data)
            rest += data
            whole = len(rest) // 8
            for (value,) in struct.iter_unpack("!Q", rest[: whole * 8]):
                self.wrong |= value != number
                number += 1
            rest = rest[whole * 8 :]

    def longest_gap(self, since: float) -> float:
        """How long nothing came, at most, since then."""
        times = [since, *(t for t in self.times if t > since), time.monotonic()]
        return max(b - a for a, b in zip(times, times[1:]))

    def stop(self) -> None:
        """Close it."""
        for sock in (self.out, self.into):
            sock.close()


class Family:
    """p is connected to j and s, s to j."""

    def __init__(
        self, ctx: Test, option: str = "PathOrder", value: str = "tcp4"
    ) -> None:
        self.devices = [Device(f"10.97.0.{i}") for i in (1, 2)]
        self.p, self.s = (ctx.node(init=INIT + dev.init()) for dev in self.devices)
        self.j = ctx.node(init=INIT + "set DeviceType dummy\n")
        self.j.start()
        for node in (self.p, self.s):
            cmd.exchange(node, self.j)
            node.cmd("add", "ConnectTo", self.j.name)
        cmd.exchange(self.p, self.s)
        self.s.cmd("set", f"{self.p}.UDPKeepalive", "20")
        self.s.start()
        self.line = Line("127.0.0.1", self.s.port)
        self.p.cmd("set", option, value)
        self.p.cmd("set", "ListenAddress", HIDDEN)  # not where j sees it
        self.p.cmd("set", f"{self.s}.Address", f"127.0.0.1 {self.line.port}")
        self.p.cmd("set", f"{self.s}.TCPPull", "no")
        self.p.cmd("add", "ConnectTo", self.s.name)
        self.p.start()
        wait_for("p and s are connected", lambda: self.direct() == 1)
        # A node hears of the other's address a moment after that, and says "network unreachable" until then
        for node, peer, dev in (
            (self.p, self.s, self.devices[1]),
            (self.s, self.p, self.devices[0]),
        ):
            wait_for(
                f"{node} knows the way to {dev.own}",
                lambda n=node, d=dev: d.own in n.cmd("dump", "subnets")[0],
            )
            wait_for(
                f"{node} reaches {peer}",
                lambda n=node, p=peer: p.name in n.cmd("dump", "reachable", "nodes")[0],
            )
        self.streams = {
            "upload": Stream(*self.devices),
            "download": Stream(*reversed(self.devices)),
        }
        time.sleep(3)
        for stream in self.streams.values():
            assert stream.got > 50 * 1024

    def direct(self) -> int:
        """How many times s had a connection with p."""
        return read_log(self.s).count(f"Connection with {self.p} (")

    def over_j(self, skip: int) -> int:
        """How many of its packets for p s has given to j, after so much of its log."""
        return sum(
            f"Sending packet from {self.s} " in line
            and f" to {self.p} " in line
            and f"via {self.j} " in line
            for line in read_log(self.s)[skip:].splitlines()
        )

    def check_gaps(self, since: float) -> None:
        """Neither stream may have stood still for LIMIT since then."""
        gaps = {name: s.longest_gap(since) for name, s in self.streams.items()}
        log.info("nothing came for %s s", {k: round(v, 1) for k, v in gaps.items()})
        for gap in gaps.values():
            check.greater(LIMIT, gap)

    def check_numbers(self) -> None:
        """What came is what was sent, in its order."""
        for stream in self.streams.values():
            stream.stop()
            check.equals(False, stream.wrong)

    def __enter__(self) -> "Family":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.line.stop()
        for dev in self.devices:
            dev.stop()


def test_dead(ctx: Test, option: str, value: str) -> None:
    """p's network changes, and changes back."""
    with Family(ctx, option, value) as family:
        cut = time.monotonic()
        family.line.cut()
        time.sleep(20)
        check.equals(1, family.direct())
        family.check_gaps(cut)
        check.greater(family.over_j(0), 0)

        mended = time.monotonic()
        family.line.mend()
        wait_for("p is back at s", lambda: family.direct() == 2)
        time.sleep(5)
        again = len(read_log(family.s))
        time.sleep(5)
        family.check_gaps(mended)
        check.equals(0, family.over_j(again))
        family.check_numbers()


def test_new(ctx: Test, option: str, value: str) -> None:
    """s dials p, by a slow line."""
    with Family(ctx, option, value) as family:
        family.line.cut()
        family.s.cmd("disconnect", family.p.name)
        time.sleep(5)
        check.greater(family.over_j(0), 0)

        family.line.stop()
        family.line = Line(HIDDEN, family.p.port)
        family.line.delay = 0.15
        address = f"127.0.0.1 {family.line.port}"
        family.s.cmd("set", f"{family.p}.Address", address)
        family.s.cmd("add", "ConnectTo", family.p.name)
        family.s.cmd("reload")
        wait_for("s has a connection with p", lambda: family.direct() == 2)
        time.sleep(5)
        ready = read_log(family.s).rindex(f"Connection with {family.p} (")
        told = read_log(family.s)[ready:].index(f"Got ADD_EDGE from {family.p} (")
        lines = read_log(family.s)[ready:][:told]
        sent = lines.count("Sending packet of ")
        log.info("until p's word came: %d for p, %d over j", sent, family.over_j(ready))
        check.greater(sent, 0)
        check.equals(0, family.over_j(ready))
        family.check_numbers()


def test_slow(ctx: Test) -> None:
    """300 ms there and back."""
    with Family(ctx) as family:
        family.line.delay = 0.15
        skip = len(read_log(family.s))
        got = {name: stream.got for name, stream in family.streams.items()}
        time.sleep(30)
        for name, stream in family.streams.items():
            check.greater(stream.got - got[name], 300 * 1024)
        check.equals(1, family.direct())
        check.equals(0, family.over_j(skip))
        family.check_numbers()


run_cases_together(
    {
        "dead": lambda ctx: test_dead(ctx, "PathOrder", "tcp4"),
        "TCPOnly": lambda ctx: test_dead(ctx, "TCPOnly", "yes"),
        "new": lambda ctx: test_new(ctx, "PathOrder", "tcp4"),
        "new, TCPOnly": lambda ctx: test_new(ctx, "TCPOnly", "yes"),
        "slow": test_slow,
    }
)
