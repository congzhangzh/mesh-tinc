#!/usr/bin/env python3
"""Test that a node asks for a key once more when the way to the other node changes.

near dials middle, and middle reaches far over the hub with the lower weight. That hub is stopped:
its connections look alive, but whatever goes there is lost, near's request for far's key as well.
As soon as middle gives the hub up, the way goes over the other one, and near has to ask again
at once, not when its request is 10 seconds old (13 if its name comes second).
"""

import os
import signal
import time

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, field
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

INIT = "set AutoConnect no\nset LogLevel 5\nset PingInterval 3\nset PingTimeout 3\n"
LIMIT = 8.5  # seconds: the hub is given up after 6 at most
ASKED = "the way to it has changed: asking again"


def dial(node: Tinc, hub: Tinc, weight: int) -> None:
    """node dials hub, over a connection of this weight."""
    cmd.exchange(node, hub)
    node.cmd("add", "ConnectTo", hub.name)
    node.cmd("set", f"{hub}.Weight", str(weight))


def asks_again(ctx: Test, sender: Sender) -> None:
    """How long does near wait for the key of far?"""
    init = INIT + "set DeviceType dummy\n"
    dead, other, middle = (ctx.node(init=init) for _ in range(3))
    far = ctx.node(init=init + "add Subnet 10.98.2.1/32\n")
    near = ctx.node(
        init=INIT
        + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
    )
    dead.start()
    other.start()
    for node in (middle, far):
        dial(node, dead, 1)
        dial(node, other, 1000)
        node.start()
    cmd.exchange(near, middle)
    cmd.exchange(near, far)
    near.cmd("add", "ConnectTo", middle.name)
    wait_for("the way over the hub", lambda: _next_hop(middle, far) == dead.name)

    os.kill(dead.pid, signal.SIGSTOP)
    try:
        near.start()
        wait_for("near knows far", lambda: "Sending REQ_KEY to" in _about(near, far))
        begin = time.monotonic()
        wait_for("data", lambda: field(far, near.name, "rx") > 0, 20)
        took = time.monotonic() - begin
    finally:
        os.kill(dead.pid, signal.SIGCONT)

    said = _about(near, far)
    log.info("the key came after %.1f s", took)
    check.greater(LIMIT, took)
    check.equals(1, said.count(ASKED))
    check.equals(2, said.count("Sending REQ_KEY to"))


def _next_hop(node: Tinc, peer: Tinc) -> str:
    out, _ = node.cmd("dump", "nodes")
    for cols in (line.split() for line in out.splitlines()):
        if cols[0] == peer.name:
            return cols[cols.index("nexthop") + 1]
    return ""  # node has not heard of it yet


def _about(node: Tinc, peer: Tinc) -> str:
    """The lines of its log about the keys of peer."""
    return "\n".join(
        line
        for line in read_log(node).splitlines()
        if f": 15 {node} {peer} " in line or f"No key from {peer} " in line
    )


with Test("a key request that went into a dead connection") as context:
    data = Sender("10.98.1.1", "10.98.2.1")
    try:
        asks_again(context, data)
    finally:
        data.stop()
