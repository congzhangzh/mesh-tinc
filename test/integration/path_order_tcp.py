#!/usr/bin/env python3
"""Test PathOrder stage 1, TCP.

UDP between a and b is blocked (each pins the other's UDP address at a black hole).

- a: PathOrder = udp4 (no tcp entry). a's own data does not go inside the meta
  connection: b receives none of it, a logs the drops, the path in use is "none", and a
  capture of a's TCP segments with data to b counts (almost) only the meta traffic.
- the same without PathOrder (control): a's data goes inside the meta connection.
- relays: h has PathOrder = udp4 and its UDP with b is blocked too; a and b reach each
  other only through h. h still relays a's data to b inside the meta connection (relayed
  traffic is never dropped for lack of a protocol entry) and counts none of it as dropped.
"""

import socket
import time
import typing as T

from testlib import check, cmd
from testlib.capture import Capture
from testlib.log import log
from testlib.pathorder import (
    INIT,
    Sender,
    arrives,
    black_hole,
    field,
    pair,
    path_in_use,
    start_a,
)
from testlib.pin import read_log, stop_on_sigterm, wait_script
from testlib.test import Test

stop_on_sigterm()

WINDOW = 5  # seconds of sending measured


def test_no_tcp(ctx: Test, order: str) -> None:
    """No tcp entry and no UDP: a's data is dropped, not sent inside the meta connection."""
    # IPv4 only: tcpdump reads TCP flags (tcp[tcpflags]) of IPv4 packets only
    a, b, sender = pair(ctx, v6=False)
    holes: T.List[socket.socket] = []
    try:
        black_hole(a, b, holes)
        black_hole(b, a, holes)
        if order:
            a.cmd("set", "PathOrder", order)
        start_a(a, b)
        time.sleep(3)  # the SPTPS session is up
        cap = Capture(f"tcp and dst port {b.port} and tcp[tcpflags] & tcp-push != 0")
        before = field(b, a.name, "rx")
        time.sleep(WINDOW)
        got = field(b, a.name, "rx") - before
        segments = cap.count()
        log.info("b received %d of a's packets in %d s", got, WINDOW)
        if order:
            check.equals(0, got)
            check.is_in(
                f"PathOrder: no allowed path for our data to {b} is up", read_log(a)
            )
            check.equals("none", path_in_use(a, b.name))
            if cap.active:
                check.true(segments <= 3)  # the meta connection's own pings, if any
        else:
            check.greater(got, 2 * WINDOW)
            if cap.active:
                check.greater(segments, 2 * WINDOW)
    finally:
        sender.stop()
        for hole in holes:
            hole.close()


def test_relay(ctx: Test) -> None:
    """h (no tcp entry, no UDP with b) still relays a's data to b."""
    sender = Sender("10.98.1.1", "10.98.2.1")
    holes: T.List[socket.socket] = []
    h = ctx.node(init=INIT)
    h.cmd("set", "Address", "127.0.0.1")
    h.cmd("set", "PathOrder", "udp4")
    b = ctx.node(init=INIT + "add Subnet 10.98.2.1/32\n")
    a = ctx.node(
        init=INIT
        + f"set DeviceType fd\nset Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
    )
    try:
        h.start()
        for one, other in ((a, h), (b, h), (a, b)):
            cmd.exchange(one, other)
        a.cmd("del", f"{b}.Address")
        b.cmd("del", f"{a}.Address")
        a.cmd("add", "ConnectTo", h.name)
        b.cmd("add", "ConnectTo", h.name)
        for one, other in ((a, b), (b, a), (h, b), (b, h)):
            black_hole(one, other, holes)
        for one in (a, b):
            one.add_script(h.script_up)
        b.start()
        wait_script(b, h.script_up)
        a.start()
        wait_script(a, h.script_up)
        arrives(a, b, timeout=30)
        text = read_log(h)
        check.not_in(f"no allowed path for our data to {b}", text)
        check.not_in(f"no allowed path for our data to {a}", text)
    finally:
        sender.stop()
        for hole in holes:
            hole.close()


with Test("PathOrder: no tcp entry, UDP blocked") as context:
    test_no_tcp(context, "udp4")

with Test("PathOrder: control, no PathOrder, UDP blocked") as context:
    test_no_tcp(context, "")

with Test("PathOrder: relayed traffic is never dropped") as context:
    test_relay(context)
