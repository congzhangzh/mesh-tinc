#!/usr/bin/env python3
"""Test that a UDP way that dies without a sign is left after about 15 seconds, also with old options.

With a pin (UDPAddress) or UDPKeepalive the default PathOrder is not in charge, and tinc's own rules
needed 20 to 30 seconds. A pin stays a pin: the way is taken again when it answers.

Needs root in a namespace of its own (`unshare -rn`, lo up) and iptables; skipped otherwise.
"""

import os
import subprocess as subp
import sys
import time

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import Sender, field
from testlib.pin import (
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

IPTABLES = "/usr/sbin/iptables"
GAP = 19.0  # seconds: up to 5 until it is asked, 10 without an answer, one each for the steps, a busy machine
BACK = 6.0  # and until it is taken again: asked every 2 seconds

if not can_capture() or not os.path.exists(IPTABLES):
    log.info("skipped: needs root in a namespace of its own, and iptables")
    sys.exit(EXIT_SKIP)


def drop_udp(on: bool) -> None:
    """Drop all UDP, or stop that."""
    subp.run(
        [IPTABLES, "-w", "-A" if on else "-D", "INPUT", "-p", "udp", "-j", "DROP"],
        check=True,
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


def test_dies(ctx: Test, line: str, wanted: int) -> None:
    """UDP dies, and comes back."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    dropped = False
    try:
        there = ctx.node(
            init="set AutoConnect no\nset DeviceType dummy\nadd Subnet 10.98.2.1/32\n"
        )
        here = ctx.node(
            init=f"set AutoConnect no\nset LogLevel 5\nset DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        there.start()
        cmd.exchange(here, there)
        here.cmd("set", f"{there}.Address", "127.0.0.1")
        here.cmd(
            "set",
            f"{there}.{line.split('=')[0]}",
            line.split("=")[1].replace("PORT", str(there.port)),
        )
        here.cmd("add", "ConnectTo", there.name)
        here.start()

        def by_udp() -> bool:
            return node_info(here, there.name)[2] & wanted == wanted

        wait_for("data by UDP", by_udp)
        wait_for("data", lambda: field(there, here.name, "rx") > 5)
        # While tinc looks for the MTU, another rule sends the data by TCP sooner
        wait_for("the MTU", lambda: f"Fixing MTU of {there} " in read_log(here))
        time.sleep(3)
        drop_udp(True)
        dropped = True
        gap = longest_gap(there, here, GAP + 1)
        log.info("%s: nothing arrived for %.2f s", line, gap)
        check.greater(GAP, gap)
        check.equals(False, by_udp())
        drop_udp(False)
        dropped = False
        wait_for("UDP again", by_udp, BACK)
        there.cmd("stop")
        here.cmd("stop")
    finally:
        sender.stop()
        if dropped:
            drop_udp(False)


with Test("a pinned UDP way dies") as context:
    test_dies(
        context, "UDPAddress=127.0.0.1 PORT", STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
    )

with Test("a UDP way with UDPKeepalive dies") as context:
    test_dies(context, "UDPKeepalive=20", STATUS_UDP_CONFIRMED)
