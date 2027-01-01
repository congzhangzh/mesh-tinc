#!/usr/bin/env python3
"""Test PathOrder with LocalDiscovery: two nodes behind one home router find each other at home.

a and b connect to h only. On the way to h each gets another source address (SNAT), as a router
does, so h tells a and b addresses at which nobody answers. The address that works is the one
each has at home, which travels with its edge (local_address).

- LocalDiscovery as it is by default: a's data to b goes straight, on udp4.
- LocalDiscovery = no, the control: it goes over h.

Needs root in a namespace of its own (`unshare -rn`, lo up) for iptables; skipped otherwise.
"""

import os
import subprocess as subp
import sys
import time

from testlib import check, cmd
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import INIT_ORDER, Sender, arrives, path_in_use
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

IPTABLES = "/usr/sbin/iptables"

if not can_capture() or not os.path.exists(IPTABLES):
    log.info("skipped: needs root in a namespace of its own and iptables")
    sys.exit(EXIT_SKIP)

HUB = "127.0.0.2"
HOME = {"a": "127.0.0.3", "b": "127.0.0.4"}
SEEN = {"a": "127.0.0.13", "b": "127.0.0.14"}


def nat(action: str) -> None:
    """The router: what a and b send to h comes from another address."""
    for who, home in HOME.items():
        rule = ["-s", home, "-d", HUB, "-j", "SNAT", "--to-source", SEEN[who]]
        subp.run([IPTABLES, "-t", "nat", action, "POSTROUTING"] + rule, check=True)


def run(ctx: Test, discovery: bool) -> None:
    """a and b behind the router, h outside."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    h = ctx.node(init=INIT_ORDER + f"set BindToAddress {HUB}\nset Address {HUB}\n")
    b = ctx.node(
        init=INIT_ORDER
        + f"set BindToAddress {HOME['b']}\nset DeviceType dummy\nadd Subnet 10.98.2.1/32\n"
    )
    a = ctx.node(
        init=INIT_ORDER
        + f"set BindToAddress {HOME['a']}\nset DeviceType fd\nset Device {sender.path}\n"
        + "add Subnet 10.98.1.1/32\n"
    )
    nat("-A")
    try:
        h.start()
        for one, other in ((a, h), (b, h), (a, b)):
            cmd.exchange(one, other)
        for one, other in ((a, b), (b, a)):
            one.cmd("del", f"{other}.Address", code=None)
            one.cmd("add", "ConnectTo", h.name)
            one.add_script(h.script_up)
            if not discovery:
                one.cmd("set", "LocalDiscovery", "no")
        for one in (b, a):
            one.start()
            wait_script(one, h.script_up)
        if discovery:
            wait_for("a straight way", lambda: path_in_use(a, b.name) == "udp4", 10)
        else:
            wait_for(
                "the end of the first step",
                lambda: f"udp4 to {b}: no answer in a step" in read_log(a),
                15,
            )
            time.sleep(1)
            check.equals(f"relay:{h}", path_in_use(a, b.name))
        arrives(a, b)
    finally:
        nat("-D")
        sender.stop()


with Test("LocalDiscovery: a straight way at home") as context:
    run(context, discovery=True)

with Test("LocalDiscovery = no: over the hub") as context:
    run(context, discovery=False)
