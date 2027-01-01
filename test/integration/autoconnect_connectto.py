#!/usr/bin/env python3
"""Test that AutoConnect never drops or cancels an outgoing a ConnectTo line made.

AutoConnect keeps about three meta connections: with more than three it closes a
random outgoing one to a node with other edges ("Autodisconnecting"), and with three
or more it deletes every outgoing waiting for its retry ("Cancelled outgoing
connection"). Before this fix it did both to ConnectTo outgoings too, which then never
dialled again while their node stayed reachable through others. An outgoing a
ConnectTo line made is now always retried, forever.

spoke (AutoConnect yes, LogLevel 5) has ConnectTo hub, a, b and c; a, b and c also
dial hub, so every node has two edges or more.
"""

import time

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log
from testlib.proc import Tinc
from testlib.test import Test


def connected_to(node: Tinc) -> set:
    """The names node has an active meta connection with."""
    out, _ = node.cmd("dump", "connections")
    return {line.split()[0] for line in out.splitlines() if line and " at " in line}


def test_connect_to_kept(ctx: Test) -> None:
    """ConnectTo connections survive AutoConnect, live and pending."""
    spoke = ctx.node(init="set AutoConnect yes\nset LogLevel 5\n")
    hub = ctx.node(init="set AutoConnect no")
    others = [ctx.node(init="set AutoConnect no") for _ in range(3)]
    for node in [hub, *others]:
        node.start()
    spoke.start()

    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    for node in [hub, *others]:
        cmd.exchange(spoke, node)
        spoke.cmd("add", "ConnectTo", node.name)
    for node in others:
        cmd.exchange(node, hub)
        node.cmd("add", "ConnectTo", hub.name)
        node.cmd("retry")
    spoke.cmd("retry")
    spoke[hub.script_up].wait()

    want = {hub.name, *(n.name for n in others)}
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not want <= connected_to(spoke):
        time.sleep(0.5)
    check.true(want <= connected_to(spoke))

    log.info("4 ConnectTo connections: two AutoConnect ticks must close none of them")
    time.sleep(12)
    check.true(want <= connected_to(spoke))
    check.not_in("Autodisconnecting", read_log(spoke))

    log.info(
        "hub stops: its ConnectTo waits for the retry, AutoConnect must not cancel it"
    )
    hub.cmd("stop")
    spoke[hub.script_down].wait()
    time.sleep(12)
    check.not_in(f"Cancelled outgoing connection to {hub}", read_log(spoke))

    log.info("hub is back: the spoke's ConnectTo reaches it again")
    hub.cmd("start")
    start = time.monotonic()
    got = spoke[hub.script_up].wait(30)
    log.info("spoke back with hub after %.1f s", time.monotonic() - start)
    check.true(got is not None)
    check.not_in("Autodisconnecting", read_log(spoke))


with Test("AutoConnect keeps ConnectTo outgoings") as context:
    test_connect_to_kept(context)
