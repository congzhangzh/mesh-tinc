#!/usr/bin/env python3

"""Test UDPAddress, which pins the UDP address of a node: the fixed-port form."""

import time

from testlib import check
from testlib.log import log
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    address_lines,
    at,
    init,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
)
from testlib.proc import Feature
from testlib.test import Test

stop_on_sigterm()


def test_pin(ctx: Test) -> None:
    """Pin with a fixed port: T1 pinned, T4 rekey, T2 strict, T3 recovery."""
    a, c, relay = init(ctx, "127.0.0.1 relay", "set KeyExpire 2\n")
    assert relay
    pin = relay.port
    try:
        log.info("T1: all UDP for c goes to the pin")
        wait_for(
            "UDP via the pin",
            lambda: at(
                a, c, "127.0.0.1", pin, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
        )
        # The pin is one-way: c may answer through the relay or straight to a
        check.greater(relay.forwarded, 0)
        check.in_file(
            a.sub("log"), f"UDP address of {c} pinned to 127.0.0.1 port {pin}"
        )
        for line in address_lines(a, c):
            check.equals(f"127.0.0.1 port {pin} (pinned)", line)
        out, _ = a.cmd("info", c.name)
        check.is_in(" udp_pinned", out)

        # KeyExpire only exists with the legacy protocol
        if Feature.LEGACY_PROTOCOL in a.features:
            log.info("T4: rekeys keep the pin")
            rekeys = read_log(a).count("Expiring symmetric keys")
            wait_for(
                "two rekeys",
                lambda: read_log(a).count("Expiring symmetric keys") >= rekeys + 2,
            )
            wait_for(
                "UDP via the pin after rekeys",
                lambda: at(
                    a, c, "127.0.0.1", pin, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
                ),
            )
            for line in address_lines(a, c):
                check.equals(f"127.0.0.1 port {pin} (pinned)", line)

        log.info(
            "T2: strict, no fallback to other UDP addresses when the pin stops answering"
        )
        c_view = node_info(c, a.name)
        relay.stop()
        wait_for(
            "UDP no longer confirmed",
            lambda: at(a, c, "127.0.0.1", pin, STATUS_UDP_PINNED, STATUS_UDP_CONFIRMED),
        )
        for _ in range(15):
            check.true(
                at(a, c, "127.0.0.1", pin, STATUS_UDP_PINNED, STATUS_UDP_CONFIRMED)
            )
            # c would learn a's real address if a sent it UDP directly
            check.equals(c_view[:2], node_info(c, a.name)[:2])
            time.sleep(0.2)
        out, _ = a.cmd("dump", "connections")
        check.is_in(f"{c} at ", out)
        for line in address_lines(a, c):
            check.equals(f"127.0.0.1 port {pin} (pinned)", line)

        log.info("T3: UDP comes back when the pin answers again")
        relay = Relay(c.port, pin)
        wait_for(
            "UDP via the pin again",
            lambda: at(
                a, c, "127.0.0.1", pin, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
        )

    finally:
        relay.stop()


with Test("pin with a fixed port") as context:
    test_pin(context)
