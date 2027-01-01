#!/usr/bin/env python3

"""Test the UDP receiving knobs UDPPull and UDPPassive.

a pins its UDP for c at a relay, so a's packets reach c from the relay's
address, while the meta connection (and so the edge) carries a's own address.
c then learns a's UDP address from two sources: the edge (pull) and a's
packets (passive). Each knob switches one of them off.
"""

import re
import time

from testlib import check
from testlib.log import log
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    TIMERS,
    address_lines,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.proc import Tinc
from testlib.test import Test
from testlib import cmd

stop_on_sigterm()


def start_pair(ctx: Test, c_knob: str) -> tuple[Tinc, Tinc, Relay]:
    """c listens; a connects to c and pins c at a relay. c_knob goes into c's hosts/a."""
    c = ctx.node(init=TIMERS)
    c.start()
    a = ctx.node(init=TIMERS)
    cmd.exchange(a, c)
    a.cmd("add", "ConnectTo", c.name)
    if c_knob:
        name, value = c_knob.split()
        c.cmd("set", f"{a}.{name}", value)
        c.cmd("reload")

    relay = Relay(c.port)
    a.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay.port}")

    a.add_script(c.script_up)
    a.start()
    wait_script(a, c.script_up)
    return a, c, relay


def relay_ports(relay: Relay) -> list[int]:
    """The ports the relay sends from towards c: how c sees a's packets."""
    return [s.getsockname()[1] for s in relay.upstream.values()]


def test_pull_off(ctx: Test) -> None:
    """UDPPull = no on c for a: only a's own packets set its address."""
    a, c, relay = start_pair(ctx, "UDPPull no")
    try:
        wait_for(
            "c confirms UDP with a",
            lambda: bool(node_info(c, a.name)[2] & STATUS_UDP_CONFIRMED),
        )
        lines = address_lines(c, a)
        log.info("c set a's address: %s", lines)
        check.true(lines)
        # The first and every address comes from a's packets (the relay), never the edge
        for line in lines:
            match = re.match(r"127\.0\.0\.1 port (\d+)", line)
            check.true(match)
            assert match
            port = int(match.group(1))
            check.is_in(port, relay_ports(relay))
            check.true(a.port != port)

        text = read_log(c)
        check.is_in(f"of {a} from an edge (UDPPull = no)", text)
        # Before a's first packet, c had no address for a and sent it nothing by UDP
        first_set = text.index(f"UDP address of {a} set to")
        before = text[:first_set]
        check.not_in("Error sending", before)
        check.not_in(f"to {a} (127.0.0.1 port {a.port})", text)

        log.info("UDPPull = no holds while the UDP keeps working")
        time.sleep(3)
        for line in address_lines(c, a):
            check.not_in(f"port {a.port}", line)
        check.true(node_info(c, a.name)[1] in relay_ports(relay))
    finally:
        relay.stop()


def test_pull_on(ctx: Test) -> None:
    """Control, no knob: c first takes a's address from the edge."""
    a, c, relay = start_pair(ctx, "")
    try:
        wait_for(
            "c confirms UDP with a",
            lambda: bool(node_info(c, a.name)[2] & STATUS_UDP_CONFIRMED),
        )
        lines = address_lines(c, a)
        log.info("c set a's address: %s", lines)
        check.equals(f"127.0.0.1 port {a.port}", lines[0])
        check.not_in("UDPPull = no", read_log(c))
    finally:
        relay.stop()


def test_passive_off(ctx: Test) -> None:
    """UDPPassive = no on c for a: a's packets don't move its address."""
    a, c, relay = start_pair(ctx, "UDPPassive no")
    try:
        wait_for(
            "a's packets reached c",
            lambda: "from its own packet (UDPPassive = no)" in read_log(c),
        )
        time.sleep(2)
        for line in address_lines(c, a):
            check.equals(f"127.0.0.1 port {a.port}", line)
        check.equals(a.port, node_info(c, a.name)[1])
    finally:
        relay.stop()


with Test("UDPPull = no") as context:
    test_pull_off(context)

with Test("UDPPull control") as context:
    test_pull_on(context)

with Test("UDPPassive = no") as context:
    test_passive_off(context)
