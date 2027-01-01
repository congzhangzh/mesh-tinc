#!/usr/bin/env python3

"""Test UDPAddress with a passive peer and with only the host pinned."""

import socket
import time

from testlib import check
from testlib.log import log
from testlib.pin import (
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    address_lines,
    at,
    init,
    stop_on_sigterm,
    wait_for,
)
from testlib.test import Test

stop_on_sigterm()


def test_passive_peer(ctx: Test) -> None:
    """T2b: replies from another address than the pin don't move the pin."""
    a, c, relay = init(ctx, "127.0.0.1 relay")
    assert relay
    try:
        wait_for(
            "UDP via the pin",
            lambda: at(
                a, c, "127.0.0.1", relay.port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
        )
        # Without root the relay can't keep a's source address, so make c send straight to a
        # by giving c a pin of its own at a's real address. This is only a test device.
        c.cmd("set", f"{a}.UDPAddress", f"127.0.0.1 {a.port}")
        # reload drops the connection to a host whose host file changed
        c.cmd("retry")
        a.cmd("retry")
        wait_for(
            "c sends to a directly",
            lambda: at(c, a, "127.0.0.1", a.port, STATUS_UDP_PINNED),
            30,
        )
        wait_for(
            "UDP via the pin with replies from c's own address",
            lambda: at(
                a, c, "127.0.0.1", relay.port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
            30,
        )
        returned, forwarded = relay.returned, relay.forwarded
        for _ in range(15):
            check.true(
                at(
                    a,
                    c,
                    "127.0.0.1",
                    relay.port,
                    STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED,
                )
            )
            time.sleep(0.2)
        # a still sends through the pin, and nothing comes back through it
        check.greater(relay.forwarded, forwarded)
        check.equals(returned, relay.returned)
        for line in address_lines(a, c):
            check.equals(f"127.0.0.1 port {relay.port} (pinned)", line)
    finally:
        relay.stop()


def test_host_only(ctx: Test) -> None:
    """T6: only the host is pinned, the port follows what tinc learns."""
    a, c, _ = init(ctx, "127.0.0.2")
    wait_for(
        "UDP to the pinned host",
        lambda: at(a, c, "127.0.0.2", c.port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED),
    )
    check.in_file(
        a.sub("log"), f"UDP address of {c} pinned to 127.0.0.2 port as learned"
    )

    log.info("T6: c moves to another port")
    c.cmd("stop")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    new_port = sock.getsockname()[1]
    sock.close()
    c.cmd("set", "Port", str(new_port))
    a.cmd("set", f"{c}.Port", str(new_port))
    c.cmd("start", "--logfile", c.sub("log"))
    a.cmd("retry")
    wait_for(
        "UDP to the pinned host at the new port",
        lambda: at(
            a, c, "127.0.0.2", new_port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
        ),
        30,
    )
    for line in address_lines(a, c):
        check.true(line.startswith("127.0.0.2 port "))


with Test("passive peer replies from another address") as context:
    test_passive_peer(context)

with Test("pin only the host") as context:
    test_host_only(context)
