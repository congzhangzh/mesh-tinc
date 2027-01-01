#!/usr/bin/env python3
"""Test PathOrder stage 2, the order.

a (an fd device sending b's subnet a 600-byte packet every 0.2 s) dials b, which it
knows at ::1 and at 127.0.0.1; b listens on both and has no PathOrder. tinc's UDP
discovery settings stay at their defaults: the order runs on its own timers.

- Each of the four entries first: within 15 s of the meta connection, a's data to b is
  on that entry (`tinc info`; for a udp entry with its MTU found, so that a 600-byte
  packet fits), and a capture of 3 s shows it: a's large frames to b are all on that
  entry (tcp first: no large UDP from a, although UDP works).
- udp before tcp where UDP is blocked (a's UDP to b goes to a socket nobody reads):
  the data is on the tcp entry within 15 s, and the udp entry never comes up.

The captures need root: run the test in a namespace of its own (`unshare -rn`, lo up).
Without root the test checks the rest and logs that it did not capture.
"""

import socket
import time
import typing as T

from testlib import check
from testlib.log import log
from testlib.pathorder import (
    INIT_ORDER,
    arrives,
    black_hole,
    large_frames,
    min_mtu,
    pair,
    path_in_use,
)
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

SIZE = 600  # a's data packets: larger than any probe a sends before the MTU is known
BIG = 400  # a captured frame at least this large is a's data (or an MTU probe, by UDP)

FIRSTS = {
    "udp4": "udp4, udp6, tcp4, tcp6",
    "udp6": "udp6, udp4, tcp6, tcp4",
    "tcp4": "tcp4, tcp6, udp4, udp6",
    "tcp6": "tcp6, tcp4, udp6, udp4",
}


def test_first(ctx: Test, first: str) -> None:
    """first is the first entry: the data goes there within 15 s, and nowhere else."""
    a, b, sender = pair(ctx, init=INIT_ORDER, size=SIZE)
    try:
        a.cmd("set", "PathOrder", FIRSTS[first])
        a.start()
        wait_script(a, b.script_up)
        start = time.monotonic()
        wait_for(
            f"a's data to b on {first}",
            lambda: path_in_use(a, b.name) == first,
            15,
        )
        if first.startswith("udp"):
            # tinc sends a packet larger than the MTU it confirmed inside the meta connection
            wait_for(
                f"a's MTU to b on {first} above {SIZE}",
                lambda: min_mtu(a, b.name) > SIZE + 100,
                15 - (time.monotonic() - start),
            )
        took = time.monotonic() - start
        log.info(
            "data on %s %.1f s after the meta connection (target 15 s), MTU %d",
            first,
            took,
            min_mtu(a, b.name),
        )
        check.true(took <= 15)
        arrives(a, b)
        counts = large_frames(a.port, b.port, BIG)
        log.info("captured: %s", counts)
        check.equals(first, path_in_use(a, b.name))
        if counts:
            check.true(counts[first] >= 10)
            for entry, count in counts.items():
                if entry != first and (
                    entry.startswith("udp") or first.startswith("tcp")
                ):
                    check.equals(0, count)
            if first.startswith("udp"):
                check.equals(0, counts["tcp4"] + counts["tcp6"])
    finally:
        sender.stop()


def test_udp_blocked(ctx: Test) -> None:
    """udp4, tcp4 where a's UDP to b is lost: the data goes on tcp4 within 15 s."""
    a, b, sender = pair(ctx, init=INIT_ORDER, size=SIZE, v6=False)
    holes: T.List[socket.socket] = []
    try:
        a.cmd("set", "PathOrder", "udp4, tcp4")
        black_hole(a, b, holes)
        a.start()
        wait_script(a, b.script_up)
        start = time.monotonic()
        wait_for(
            "a's data to b on tcp4",
            lambda: path_in_use(a, b.name) == "tcp4",
            15,
        )
        took = time.monotonic() - start
        log.info(
            "data on tcp4 %.1f s after the meta connection (target 15 s)", took
        )
        check.true(took <= 15)
        arrives(a, b)
        time.sleep(7)  # longer than a step: the udp entry was tried and did not answer
        check.equals("tcp4", path_in_use(a, b.name))
        text = read_log(a)
        check.not_in("udp4 to " + b.name + " is up", text)
        check.is_in("no answer in a step of", text)
    finally:
        sender.stop()
        for hole in holes:
            hole.close()


for first_entry in FIRSTS:
    with Test(f"PathOrder: {first_entry} first") as context:
        test_first(context, first_entry)

with Test("PathOrder: udp before tcp, UDP blocked") as context:
    test_udp_blocked(context)
