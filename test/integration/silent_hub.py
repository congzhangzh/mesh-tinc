#!/usr/bin/env python3
"""Test that a node dials beside a TCP connection that has fallen silent.

The node it dialled may be on another network now: it cannot dial back if it has no ConnectTo for us,
and nothing tells us. The hub here has two addresses, the spoke's data for it goes by TCP only, and all
packets to and from the first address are dropped.

- For good: the data goes on over the second address soon, and the hub was never unreachable. Before,
  the spoke waited for its regular PING, about a minute.
- For less than SILENT_TIME (2 s): nothing is dialled.
- Without traffic: nothing is dialled either.

Needs root in a namespace of its own (`unshare -rn`, lo up) and iptables; skipped otherwise.
"""

import os
import re
import subprocess as subp
import sys
import time

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import Sender, field
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

IPTABLES = "/usr/sbin/iptables"
FIRST, SECOND = "127.0.0.2", "127.0.0.3"
INIT = "set AutoConnect no\nset LogLevel 5\nset TCPOnly yes\n"
GAP = 6.0  # seconds: 2 of silence, up to one until it is seen, the dial, and a busy machine
BESIDE = "has not acknowledged anything"

if not can_capture() or not os.path.exists(IPTABLES):
    log.info("skipped: needs root in a namespace of its own, and iptables")
    sys.exit(EXIT_SKIP)


def drop(on: bool) -> None:
    """Drop what goes to the hub's first address and comes from it, or stop that."""
    for way in ("-d", "-s"):
        subp.run(
            [IPTABLES, "-w", "-A" if on else "-D", "INPUT", way, FIRST, "-j", "DROP"],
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


def test_silent(ctx: Test) -> None:
    """A short pause, a quiet one, and one that does not end."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    dropped = False
    try:
        hub = ctx.node(init=INIT + "set DeviceType dummy\nadd Subnet 10.98.2.1/32\n")
        spoke = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
        )
        hub.start()
        cmd.exchange(spoke, hub)
        spoke.cmd("set", f"{hub}.Address", FIRST)
        spoke.cmd("add", f"{hub}.Address", SECOND)
        spoke.cmd("add", "ConnectTo", hub.name)
        spoke.start()
        wait_for("data", lambda: field(hub, spoke.name, "rx") > 5)
        check.is_in(f"Connected to {hub} ({FIRST} ", read_log(spoke))

        log.info("a pause that is short")
        drop(True)
        dropped = True
        time.sleep(1.2)
        drop(False)
        dropped = False
        time.sleep(4)
        check.not_in(BESIDE, read_log(spoke))

        log.info("nobody sends anything")
        sender.paused = True
        time.sleep(3)
        drop(True)
        dropped = True
        time.sleep(4)
        drop(False)
        dropped = False
        check.not_in(BESIDE, read_log(spoke))
        sender.paused = False
        time.sleep(3)

        log.info("the hub is gone from its first address")
        skip = len(read_log(spoke))
        drop(True)
        dropped = True
        gap = longest_gap(hub, spoke, 10)
        log.info("nothing arrived for %.2f s", gap)
        check.greater(GAP, gap)
        text = read_log(spoke)[skip:]
        check.is_in(BESIDE, text)
        moved = re.findall(
            r"The meta connection with \S+ moves from (\S+) .* to (\S+) ", text
        )
        check.equals([(FIRST, SECOND)], moved)
        check.not_in("became unreachable", text)
    finally:
        sender.stop()
        if dropped:
            drop(False)


with Test("a node dials beside a silent connection") as context:
    test_silent(context)
