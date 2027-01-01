#!/usr/bin/env python3
"""Test IPv6 candidates in a TCP hole punch (PunchAddress, DirectPath).

Layout: hub h; x and y connect to h only (IPv4), with TCPHolePunch on and DirectPath = tcp
for each other, so a punch starts as soon as they send each other anything (x has an fd
device and sends y's subnet a packet every 0.2 s); either end may be the one that asks.
Each offers its IPv6 candidates with PunchAddress (::1 here: a lab has no global IPv6).

- one candidate each: the first step dials the pair (::1, ::1), and the direct connection
  runs over IPv6.
- the first-listed candidate of one end is stale (2001:db8::1): its pair fails, the
  schedule goes on to the next pair, and the connection still comes up over ::1,
  whichever end has the stale one.
- no DirectPath on the answering end: it ignores the asker's IPv6 candidates and does not
  dial them (an address no node saw it at), and offers none itself.
"""

import array
import os
import re
import socket
import sys
import tempfile
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import (
    TIMERS,
    ipv4_packet,
    read_log,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

INIT = (
    TIMERS
    + """
    set AddressFamily any
    set Address 127.0.0.1
    set PingTimeout 3
"""
)

STALE = "2001:db8::1"


# The same sender as direct_path.py's (importing it would run that test)
class Sender:  # pylint: disable=too-few-public-methods
    """Hands a its fd device, then sends b's subnet a packet every 0.2 s."""

    def __init__(self) -> None:
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.path = tempfile.mkstemp()[1] + ".socket"
        self.unix.bind(self.path)
        self.unix.listen(1)
        self.mine, self.his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.running = True
        threading.Thread(target=self._hand_over, daemon=True).start()

    def _hand_over(self) -> None:
        conn, _ = self.unix.accept()
        with conn:
            conn.sendmsg(
                [b" "],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        array.array("i", [self.his.fileno()]),
                    )
                ],
            )
        while self.running:
            try:
                self.mine.send(ipv4_packet("10.98.1.1", "10.98.2.1"))
            except OSError:
                return
            time.sleep(0.2)

    def stop(self) -> None:
        """Stop sending and close everything."""
        self.running = False
        time.sleep(0.3)
        for sock in (self.unix, self.mine, self.his):
            sock.close()
        os.remove(self.path)


def have_ipv6_loopback() -> bool:
    """The test needs ::1."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


def connection_host(node: Tinc, peer: Tinc) -> T.Optional[str]:
    """The address node's meta connection with peer runs to, or None."""
    out, _ = node.cmd("dump", "connections")
    match = re.search(rf"^{peer} at (\S+) port ", out, re.M)
    return match.group(1) if match else None


def setup(
    ctx: Test, x_addrs: T.List[str], y_addrs: T.List[str], y_direct: bool = True
) -> T.Tuple[Tinc, Tinc, Tinc, Sender]:
    """Start h, y and x; x sends, so x asks. *_addrs: PunchAddress lines."""
    sender = Sender()
    h = ctx.node(init=INIT)
    y = ctx.node(
        init=INIT
        + "set TCPHolePunch yes\nset DeviceType dummy\nadd Subnet 10.98.2.1/32\n"
    )
    x = ctx.node(
        init=INIT
        + "set TCPHolePunch yes\nset DeviceType fd\n"
        + f"set Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
    )
    h.start()
    for one, other in ((x, h), (y, h), (x, y)):
        cmd.exchange(one, other)
    x.cmd("del", f"{y}.Address")
    y.cmd("del", f"{x}.Address")
    x.cmd("add", "ConnectTo", h.name)
    y.cmd("add", "ConnectTo", h.name)
    for node, addrs in ((x, x_addrs), (y, y_addrs)):
        for addr in addrs:
            node.cmd("add", "PunchAddress", addr)
    x.cmd("set", f"{y}.DirectPath", "tcp")
    if y_direct:
        y.cmd("set", f"{x}.DirectPath", "tcp")

    for one in (x, y):
        one.add_script(h.script_up)
    y.start()
    wait_script(y, h.script_up)
    x.start()
    wait_script(x, h.script_up)
    return h, x, y, sender


def over_ipv6(x: Tinc, y: Tinc, timeout: float) -> None:
    """x and y get a direct connection, and it runs over ::1 at both ends."""
    wait_for(
        "a direct connection over IPv6",
        lambda: connection_host(x, y) == "::1" and connection_host(y, x) == "::1",
        timeout,
    )


def test_one_each(ctx: Test) -> None:
    """One candidate each: the first pair connects them over IPv6."""
    _, x, y, sender = setup(ctx, ["::1"], ["::1"])
    try:
        over_ipv6(x, y, 15)
        both = read_log(x) + read_log(y)
        asks = re.search(r"TCP hole punch: asking \S+, .*IPv6 candidates: 6 ::1 ", both)
        answers = re.search(
            r"TCP hole punch: answering \S+, .*IPv6 candidates: 6 ::1 ", both
        )
        check.true(asks and answers)
        check.true(re.search(r"dialling \S+ \(::1 port \d+\) from ::1 port \d+", both))
    finally:
        sender.stop()


def test_stale_first(ctx: Test, stale_on_asker: bool) -> None:
    """A stale first candidate costs one step; the next pair connects them."""
    stale = [STALE, "::1"]
    x_addrs, y_addrs = (stale, ["::1"]) if stale_on_asker else (["::1"], stale)
    _, x, y, sender = setup(ctx, x_addrs, y_addrs)
    try:
        over_ipv6(x, y, 20)
        both = read_log(x) + read_log(y)
        check.is_in(STALE, both)
        log.info("stale candidate tried, then ::1 connected")
    finally:
        sender.stop()


def test_guard(ctx: Test) -> None:
    """No DirectPath on y: y neither dials x's IPv6 candidates nor offers its own."""
    _, x, y, sender = setup(ctx, ["::1"], ["::1"], y_direct=False)
    # without DirectPath, y never asks: x is the asker
    try:
        wait_for(
            "x asked y",
            lambda: f"TCP hole punch: asking {y}" in read_log(x),
            20,
        )
        wait_for(
            "y ignored x's IPv6 candidates",
            lambda: f"ignoring the IPv6 candidates of {x}, no DirectPath"
            in read_log(y),
            10,
        )
        y_log = read_log(y)
        check.false(re.search(rf"dialling {x} \(::1 ", y_log))
        answers = [l for l in y_log.splitlines() if f"answering {x}" in l]
        check.true(answers)
        for line in answers:
            check.not_in("IPv6 candidates", line)
    finally:
        sender.stop()


if not have_ipv6_loopback():
    log.info("no IPv6 loopback, skipping")
    sys.exit(77)

with Test("IPv6 candidates: one each, x asks") as context:
    test_one_each(context)

with Test("IPv6 candidates: the asker's first candidate is stale") as context:
    test_stale_first(context, stale_on_asker=True)

with Test("IPv6 candidates: the answerer's first candidate is stale") as context:
    test_stale_first(context, stale_on_asker=False)

with Test("IPv6 candidates: none dialled or offered without DirectPath") as context:
    test_guard(context)
