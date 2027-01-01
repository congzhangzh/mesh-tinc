#!/usr/bin/env python3
"""Test the round trip time in `tinc dump nodes` and `tinc info`.

- Nothing set (the default path order): both ends show the time of their UDP path.
- Data over TCP (PathOrder = tcp4, and DataOverTCP): the time of the meta connection. Its
  first value comes at once, not after PingInterval, and it is a true one: at least
  2 x 0.2 s through a relay that holds TCP back for 0.2 s.
- Through a relay there is no time, and `tinc info` says why.
"""

import re
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import INIT_ORDER, dump_line, pair, path_in_use, start_a
from testlib.pin import stop_on_sigterm, wait_for, wait_script
from testlib.proc import Tinc
from testlib.slow_tcp import SlowTcp
from testlib.test import Test

stop_on_sigterm()

SLOW = 0.2


def dump_rtt(node: Tinc, peer: Tinc) -> T.Optional[float]:
    """The rtt of peer in node's `dump nodes` in ms, or None."""
    match = re.search(r" rtt (\d+\.\d{3})\b", dump_line(node, peer.name))
    return float(match.group(1)) if match else None


def info_rtt(node: Tinc, peer: Tinc) -> str:
    """What `tinc info peer` says after "RTT:"."""
    out, _ = node.cmd("info", peer.name)
    match = re.search(r"^RTT:\s+(.*)$", out, re.M)
    return match.group(1) if match else ""


def has_rtt(node: Tinc, peer: Tinc, path: str, at_least: float = 0) -> None:
    """node's data to peer goes on path, and node shows that path's rtt."""
    wait_for(f"{node} uses {path}", lambda: path_in_use(node, peer.name) == path)
    wait_for(f"{node} shows an rtt", lambda: dump_rtt(node, peer) is not None, 10)
    rtt = dump_rtt(node, peer)
    log.info("%s -> %s by %s: rtt %s ms", node, peer, path, rtt)
    assert rtt is not None and at_least <= rtt < at_least + 2000
    check.true(re.fullmatch(r"\d+\.\d{3}", info_rtt(node, peer)))


def test_udp(ctx: Test) -> None:
    """The default order, data by UDP."""
    a, b, sender = pair(ctx, init=INIT_ORDER, v6=False)
    try:
        start_a(a, b)
        has_rtt(a, b, "udp4")
        has_rtt(b, a, "udp4")
    finally:
        sender.stop()


def test_tcp(ctx: Test, a_extra: str, b_opt: str) -> None:
    """Data inside a slow meta connection."""
    a, b, sender = pair(ctx, init=INIT_ORDER, v6=False, a_extra=a_extra)
    slow = SlowTcp(("127.0.0.1", b.port), SLOW)
    try:
        a.cmd("set", f"{b}.Address", f"127.0.0.1 {slow.port}")
        if b_opt:
            a.cmd("set", f"{b}.{b_opt}", "yes")
        start_a(a, b)
        has_rtt(a, b, "tcp4", at_least=2 * SLOW * 1000)
    finally:
        sender.stop()
        slow.stop()


def test_relay(ctx: Test) -> None:
    """a only has TCP and no connection with c: its data goes through b."""
    a, b, sender = pair(ctx, init=INIT_ORDER, v6=False, a_extra="set PathOrder tcp4\n")
    try:
        c = ctx.node(init=INIT_ORDER)
        cmd.exchange(b, c)
        c.cmd("add", "ConnectTo", b.name)
        a.add_script(c.script_up)
        start_a(a, b)
        c.cmd("start")
        wait_script(a, c.script_up)
        check.equals(f"relay:{b}", path_in_use(a, c.name))
        check.equals(None, dump_rtt(a, c))
        check.equals(f"unknown, not measured through a relay ({b})", info_rtt(a, c))
    finally:
        sender.stop()


with Test("rtt of a UDP path") as context:
    test_udp(context)

with Test("rtt of a TCP path, PathOrder = tcp4") as context:
    test_tcp(context, "set PathOrder tcp4\n", "")

with Test("rtt of a TCP path, DataOverTCP") as context:
    test_tcp(context, "", "DataOverTCP")

with Test("no rtt through a relay, and why") as context:
    test_relay(context)
