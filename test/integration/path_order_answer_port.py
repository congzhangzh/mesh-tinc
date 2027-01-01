#!/usr/bin/env python3
"""A UDP probe is answered from the port it came in on, also when that is not the first one.

c listens on two ports of 127.0.0.1 and runs the default order. a's UDPAddress for c is a relay
in front of c's second port, which passes back only what comes from that port, as a firewall or
a NAT router would. Answers from c's first port never reach a, so a would never confirm UDP.

A pair with one port each is served as ever: each side's data goes by that side's own order,
also when only one of them puts tcp4 first.
"""

import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import INIT_ORDER, arrives, pair, path_in_use, start_a
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    at,
    held_ports,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.test import Test

stop_on_sigterm()


def test_answer_port(ctx: Test, by: int) -> None:
    """a reaches c by c's port number `by` (0 or 1) and confirms UDP."""
    c = ctx.node(init=INIT_ORDER)
    with held_ports(2) as ports:
        c.cmd("set", "Port", str(ports[0]))
        for port in ports:
            c.cmd("add", "BindToAddress", f"127.0.0.1 {port}")
        c.start()

    a = ctx.node(init=INIT_ORDER)
    cmd.exchange(a, c)
    a.cmd("add", "ConnectTo", c.name)
    relay = Relay(ports[by], strict=True)
    try:
        a.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay.port}")
        a.add_script(c.script_up)
        a.start()
        wait_script(a, c.script_up)
        wait_for(
            f"UDP by c's port {by + 1}",
            lambda: at(
                a,
                c,
                "127.0.0.1",
                relay.port,
                STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED,
            ),
        )
        log.info("%d packets back, %d from a wrong port", relay.returned, relay.strays)
        check.greater(relay.returned, 0)
        check.equals(0, relay.strays)
    finally:
        relay.stop()


def test_one_port(ctx: Test, a_first: str, b_first: str) -> None:
    """a and b listen on one port each; each one's path is the first entry of its order."""
    order = {"udp4": "udp4, tcp4", "tcp4": "tcp4, udp4"}
    a, b, sender = pair(
        ctx,
        a_extra=f"set PathOrder {order[a_first]}\n",
        b_extra=f"set PathOrder {order[b_first]}\n",
        v6=False,
        init=INIT_ORDER,
    )
    try:
        start_a(a, b)

        def paths() -> T.Tuple[str, str]:
            return path_in_use(a, b.name), path_in_use(b, a.name)

        wait_for(
            f"a on {a_first}, b on {b_first}",
            lambda: paths() == (a_first, b_first),
        )
        arrives(a, b)
        check.equals((a_first, b_first), paths())
    finally:
        sender.stop()


with Test("the second port answers for itself") as context:
    test_answer_port(context, 1)

with Test("the first port still answers") as context:
    test_answer_port(context, 0)

with Test("one port each, udp4 first on both") as context:
    test_one_port(context, "udp4", "udp4")

with Test("one port each, tcp4 first on a only") as context:
    test_one_port(context, "tcp4", "udp4")

with Test("one port each, tcp4 first on b only") as context:
    test_one_port(context, "udp4", "tcp4")
