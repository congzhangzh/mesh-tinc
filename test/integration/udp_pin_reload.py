#!/usr/bin/env python3

"""Test UDPAddress across reloads and restarts."""

from testlib import check
from testlib.log import log
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    at,
    init,
    node_info,
    stop_on_sigterm,
    wait_for,
)
from testlib.test import Test

stop_on_sigterm()


def test_reload(ctx: Test) -> None:
    """T5: reload moves the pin, the pin survives c going down and up, removing it unpins."""
    a, c, relay = init(ctx, "127.0.0.1 relay")
    assert relay
    try:
        wait_for(
            "UDP via the pin",
            lambda: at(
                a, c, "127.0.0.1", relay.port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
        )
        log.info("T5: reload moves the pin")
        relay2 = Relay(c.port)
        try:
            a.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay2.port}")
            a.cmd("retry")
            wait_for(
                "UDP via the new pin",
                lambda: at(
                    a,
                    c,
                    "127.0.0.1",
                    relay2.port,
                    STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED,
                ),
            )

            log.info("T5: the pin survives c going down and up")
            c.cmd("stop")
            wait_for("c unreachable", lambda: not node_info(a, c.name)[2] & 0x10)
            check.true(node_info(a, c.name)[2] & STATUS_UDP_PINNED)
            c.cmd("start", "--logfile", c.sub("log"))
            a.cmd("retry")
            wait_for(
                "UDP via the new pin after restart",
                lambda: at(
                    a,
                    c,
                    "127.0.0.1",
                    relay2.port,
                    STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED,
                ),
                30,
            )

            log.info("T5: removing UDPAddress unpins")
            # The pair then runs PathOrder's default order, which keeps a UDP path that
            # still answers (here the relay): stop it, so that only c's own address does
            relay2.stop()
            a.cmd("del", f"{c}.UDPAddress")
            a.cmd("retry")
            wait_for(
                "normal UDP discovery",
                lambda: at(a, c, None, c.port, STATUS_UDP_CONFIRMED, STATUS_UDP_PINNED),
                30,
            )
            check.in_file(a.sub("log"), f"UDP address of {c} is no longer pinned")
        finally:
            relay2.stop()
    finally:
        relay.stop()


with Test("reload, restart and unpin") as context:
    test_reload(context)
