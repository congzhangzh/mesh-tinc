#!/usr/bin/env python3
"""Test that two nodes in one home keep each other when their only center is gone.

Both have a ConnectTo for the center alone, and reach each other directly by UDP at private addresses.
When the program of the center ends, one dials the other. Not with NeighbourLink = no, and not
if the network has changed since the other node answered: somebody else can be at that address then.
An answer that comes after the change, but not to a question asked since, does not count either.

Needs root in a namespace of its own (`unshare -rn`, lo up); skipped otherwise.
"""

import os
import shutil
import subprocess as subp
import sys
import time
import typing as T

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import Sender, field
from testlib.pin import (
    STATUS_UDP_CONFIRMED,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

HOME = {"center": "192.168.77.1", "one": "192.168.77.2", "two": "192.168.77.3"}
GAP = 6.0  # seconds: 2 until it is sure that the center does not come back, and the handshakes
DIAL = "without a center: dialling it as a neighbour"

if not can_capture():
    log.info("skipped: needs root in a namespace of its own")
    sys.exit(EXIT_SKIP)


def address(what: str, value: str) -> None:
    """Add or remove an address of this machine."""
    subp.run(["ip", "addr", what, f"{value}/32", "dev", "lo"], check=True)


def longest_gap(at: Tinc, source: Tinc, seconds: float) -> float:
    """How long nothing of source's data arrived, at most."""
    begin = last = time.monotonic()
    count, gap = field(at, source.name, "rx"), 0.0
    while time.monotonic() - begin < seconds:
        time.sleep(0.05)
        more = field(at, source.name, "rx")
        if more != count:
            count, last = more, time.monotonic()
        gap = max(gap, time.monotonic() - last)
    return gap


def lose_center(ctx: Test, line: str, changes: bool) -> T.Tuple[float, str]:
    """The longest gap after the center is gone, and what both nodes say from then on."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    try:
        init = "set AutoConnect no\nset LogLevel 5\n" + line
        center = ctx.node(
            init=init + f"set DeviceType dummy\nset BindToAddress {HOME['center']}\n"
        )
        two = ctx.node(
            init=init
            + f"set DeviceType dummy\nset BindToAddress {HOME['two']}\nadd Subnet 10.98.2.1/32\n"
        )
        one = ctx.node(
            init=init
            + f"set DeviceType fd\nset Device {sender.path}\nset BindToAddress {HOME['one']}\nadd Subnet 10.98.1.1/32\n"
        )
        center.start()
        for node in (one, two):
            cmd.exchange(node, center)
            node.cmd("set", f"{center}.Address", HOME["center"])
            node.cmd("add", "ConnectTo", center.name)
        two.start()
        one.start()

        def direct() -> bool:  # only the one that sends data asks for it
            return bool(node_info(one, two.name)[2] & STATUS_UDP_CONFIRMED)

        wait_for("UDP", direct)
        wait_for("data", lambda: field(two, one.name, "rx") > 5)
        time.sleep(2)
        skip = {node: len(read_log(node)) for node in (one, two)}
        center.cmd("stop")
        if changes:
            address("add", "192.168.78.1")
        gap = longest_gap(two, one, GAP + 1)
        said = "".join(read_log(node)[skip[node] :] for node in (one, two))
        one.cmd("stop")
        two.cmd("stop")
        return gap, said
    finally:
        sender.stop()
        if changes:
            address("del", "192.168.78.1")


for home in HOME.values():
    address("add", home)

with Test("two nodes keep each other without a center") as context:
    silence, text = lose_center(context, "", False)
    log.info("nothing arrived for %.2f s", silence)
    check.is_in(DIAL, text)
    check.greater(GAP, silence)

with Test("not with NeighbourLink = no") as context:
    silence, text = lose_center(context, "set NeighbourLink no\n", False)
    check.not_in(DIAL, text)
    check.greater(silence, GAP - 1)

with Test("not after a change of the network") as context:
    silence, text = lose_center(context, "", True)
    check.not_in(DIAL, text)
    check.greater(silence, GAP - 1)


# A change of our own network gives our questions a mark, and only answers with it count for a while
NOT_OURS = "not to a question we asked on this line"
CHANGED = "looking for the packet sizes again"
DATA = "150-550"  # bytes: our data as IP packets lies between; the probes for UDP are shorter, those for the size (from MINMTU, 512, on) longer
NFT = shutil.which("nft", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")


def drop_questions(on: bool) -> None:
    """The probes of one do not reach two any more, its data does. Or stop that."""
    rule = (
        f"add table ip lost; add chain ip lost in {{ type filter hook input priority 0; }}; add rule ip lost in"
        f" ip saddr {HOME['one']} ip daddr {HOME['two']} meta l4proto udp meta length != {DATA} drop"
    )
    subp.run([str(NFT), rule if on else "delete table ip lost"], check=True)


def change_then_lose_center(ctx: Test, lost: bool) -> str:
    """What both nodes say after the center is gone. The network changed just before that. If lost, one gets no answer
    since the change, only what two tells by itself: the size of the biggest packet it got (UDPKeepalive: no PathOrder)."""
    senders = [
        Sender("10.98.1.1", "10.98.2.1", 400),
        Sender("10.98.2.1", "10.98.1.1", 400),
    ]
    dropped = changed = False
    try:
        # Interval 1: an unasked answer goes with nearly every packet
        init = "set AutoConnect no\nset LogLevel 5\nset UDPDiscoveryKeepaliveInterval 1\n"
        center = ctx.node(
            init=init + f"set DeviceType dummy\nset BindToAddress {HOME['center']}\n"
        )
        one, two = (
            ctx.node(
                init=init
                + f"set DeviceType fd\nset Device {senders[i].path}\nset BindToAddress {HOME[name]}\nadd Subnet 10.98.{i + 1}.1/32\n"
            )
            for i, name in enumerate(("one", "two"))
        )
        center.start()
        for node in (one, two):
            cmd.exchange(node, center)
            node.cmd("set", f"{center}.Address", HOME["center"])
            node.cmd("add", "ConnectTo", center.name)
        cmd.exchange(one, two)
        one.cmd("set", f"{two}.UDPKeepalive", "20")
        two.cmd("set", f"{one}.UDPKeepalive", "20")
        two.start()
        one.start()
        for here, there in ((one, two), (two, one)):
            wait_for(
                "UDP",
                lambda h=here, t=there: bool(
                    node_info(h, t.name)[2] & STATUS_UDP_CONFIRMED
                ),
            )
        wait_for("data", lambda: field(two, one.name, "rx") > 5)
        for here, there in ((one, two), (two, one)):
            wait_for("size", lambda h=here, t=there: field(h, t.name, "(min") >= 512)
        time.sleep(2)
        skip = {node: len(read_log(node)) for node in (one, two)}
        if lost:
            drop_questions(True)
            dropped = True
        address("add", "192.168.78.1")
        changed = True
        for node in (one, two):  # as if the line had changed
            node.cmd("retry")
        for node in (one, two):
            wait_for("the change", lambda n=node: CHANGED in read_log(n)[skip[n] :])
        if lost:
            # Only one gets it: on the wire it is as short as a question, and those of one are dropped
            wait_for(
                "an answer that nobody asked for",
                lambda: NOT_OURS in read_log(one)[skip[one] :],
            )
        else:
            time.sleep(1.5)
        center.cmd("stop")
        time.sleep(GAP)
        said = "".join(read_log(node)[skip[node] :] for node in (one, two))
        one.cmd("stop")
        two.cmd("stop")
        return said
    finally:
        for sender in senders:
            sender.stop()
        if changed:
            address("del", "192.168.78.1")
        if dropped:
            drop_questions(False)


if not NFT:
    log.info("not tested, no nft: answers that nobody asked for")
    sys.exit(0)

with Test("again after a change, once the other one has answered") as context:
    check.is_in(DIAL, change_then_lose_center(context, False))

with Test("not for an answer to no question asked since the change") as context:
    check.not_in(DIAL, change_then_lose_center(context, True))
