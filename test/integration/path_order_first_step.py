#!/usr/bin/env python3
"""Test PathOrder's first step when a peer has an IPv6 address, but does not answer there by UDP.

No PathOrder anywhere: the default, udp6, udp4, tcp6, tcp4. a knows b at ::1 and at 127.0.0.1,
and b listens on 127.0.0.1 only. a asks by udp6 for one step (5 s) and then goes on with udp4.

- a's data goes by udp4 within 15 s of the meta connection.
- During the step it goes by TCP, and none of it gets lost.

path_order_default.py has a like case, with a firewall: that one needs root. This one does not.
"""

import time

from testlib import check
from testlib.log import log
from testlib.pathorder import INIT_ORDER, arrives, field, pair, path_in_use, start_a
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.test import Test

stop_on_sigterm()

LIMIT = 15


def test_first_step(ctx: Test) -> None:
    """b is silent at its first address."""
    a, b, sender = pair(
        ctx, init=INIT_ORDER, b_extra="set ListenAddress 127.0.0.1\n", v6=True
    )
    try:
        start_a(a, b)
        begin = time.monotonic()
        wait_for("udp4", lambda: path_in_use(a, b.name) == "udp4", LIMIT)
        log.info("udp4 %.1f s after the meta connection", time.monotonic() - begin)
        arrives(a, b)

        # Without this step nothing was tested
        text = read_log(a)
        check.is_in(f"PathOrder: trying udp6 to {b} for ", text)
        check.is_in(f"PathOrder: udp6 to {b}: no answer in a step of ", text)
        step = text[text.index(f"trying udp6 to {b} for ") :]
        step = step[: step.index(f"udp6 to {b}: no answer in a step of ")]
        by_tcp = step.count(f"Sending PACKET to {b} ")
        check.greater(by_tcp, 10)

        sender.paused = True
        wait_for(
            "all data", lambda: field(b, a.name, "rx") == field(a, b.name, "tx"), 5
        )
        log.info(
            "%d packets sent, %d of them by TCP during the step, all arrived",
            field(a, b.name, "tx"),
            by_tcp,
        )
    finally:
        sender.stop()


with Test("PathOrder: no answer in the first step") as context:
    test_first_step(context)
