#!/usr/bin/env python3
"""Test PathOrder stage 1, the families and UDP.

a (an fd device sending b's subnet a packet every 0.2 s) dials b, which it knows at ::1
first and at 127.0.0.1 second. b has no PathOrder.

- a: PathOrder = udp4, tcp4. No IPv6 socket on a, a skips ::1, and no IPv6
  packet on the loopback; a's data reaches b by UDP.
- the same without PathOrder (control): a listens on IPv6 and dials ::1, and the
  capture sees it, so the capture above would have seen a leak.
- a: PathOrder = tcp4, tcp6. a sends no UDP and answers none: no UDP packet
  from a's port, neither end confirms UDP, a's data reaches b inside the meta connection.

The captures need root: run the test in a namespace of its own (`unshare -rn`, lo up).
Without root the test checks the rest and logs that it did not capture.
"""

import time

from testlib import check
from testlib.capture import Capture
from testlib.log import log
from testlib.pathorder import (
    arrives,
    listening,
    pair,
    path_in_use,
    start_a,
    udp_confirmed,
)
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.test import Test

stop_on_sigterm()


def test_no_ipv6(ctx: Test, order: str) -> None:
    """No ipv6 entry: no IPv6 listener, no IPv6 dial, no IPv6 packet. order "": the control."""
    a, b, sender = pair(ctx)
    try:
        if order:
            a.cmd("set", "PathOrder", order)
        cap = Capture("ip6")
        start_a(a, b)
        arrives(a, b)
        v6 = [addr for addr in listening(a) if addr.startswith("[")]
        log.info("a listens on %s", listening(a))
        text = read_log(a)
        if order:
            check.equals([], v6)
            log.info("::1 is never dialled: left out at the lookup, or at the dial")
            check.not_in(f"Trying to connect to {b} (::1", text)
            check.true(
                "Error looking up ::1" in text or f"Not dialling {b} at ::1" in text
            )
            wait_for(
                "a's data to b by IPv4 UDP",
                lambda: path_in_use(a, b.name) == "udp4",
            )
            time.sleep(2)
            packets = cap.count()
            if cap.active:
                check.equals(0, packets)
        else:
            check.true(v6)
            packets = cap.count()
            if cap.active:
                check.greater(packets, 0)
    finally:
        sender.stop()


def test_no_udp(ctx: Test) -> None:
    """No udp entry: a sends no UDP and answers none; its data goes inside the meta connection."""
    a, b, sender = pair(ctx)
    try:
        a.cmd("set", "PathOrder", "tcp4, tcp6")
        cap = Capture("udp")
        start_a(a, b)
        arrives(a, b)
        time.sleep(
            4
        )  # UDP discovery runs every second: long enough to confirm UDP if a answered
        check.false(udp_confirmed(a, b.name))
        check.false(udp_confirmed(b, a.name))
        in_use = path_in_use(a, b.name)
        log.info(
            "path in use: %s (a dials ::1 first, both families are listed)", in_use
        )
        check.true(in_use in ("tcp4", "tcp6"))
        log.info(
            "a's log on b's UDP: %s",
            "ignored" if "Ignoring UDP" in read_log(a) else "nothing came",
        )
        packets = cap.count(f"src port {a.port}")
        if cap.active:
            check.equals(0, packets)
    finally:
        sender.stop()


with Test("PathOrder: no ipv6 entry") as context:
    test_no_ipv6(context, "udp4, tcp4")

with Test("PathOrder: control, no PathOrder") as context:
    test_no_ipv6(context, "")

with Test("PathOrder: no udp entry") as context:
    test_no_udp(context)
