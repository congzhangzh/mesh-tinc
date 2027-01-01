#!/usr/bin/env python3

"""Test TCPHolePunch: two nodes that cannot dial each other get a direct meta
connection through a hole punch coordinated over a hub.

There is no NAT here (that needs root): a's Address for b is wrong, and b has no
Address for a, so neither can dial the other on its own; both reach the hub h.
On real NATs the two dials cross as a TCP simultaneous open. On loopback b's dial
always lands first, on a's listening socket, and a's own dial then fails (the
four-tuple is taken), which tests the other half of the design: an end that
accepted the punch still picks its role by name."""

import re
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

STATUS_PUNCH = 0x10000

INIT = """
    set AddressFamily ipv4
    set Address 127.0.0.1
    set AutoConnect no
    set LogLevel 5
    set PingTimeout 3
"""


def connections(node: Tinc, peer: Tinc) -> T.List[T.Tuple[int, int]]:
    """(port, status) of every meta connection node has with peer."""
    out, _ = node.cmd("dump", "connections")
    return [
        (int(port), int(status, 16))
        for port, status in re.findall(
            rf"^{peer} at 127\.0\.0\.1 port (\d+) options \S+ socket \S+ status ([0-9a-f]+)",
            out,
            re.M,
        )
    ]


def setup(
    ctx: Test, a_punch: bool, b_punch: bool, a_smaller: bool = True
) -> T.Tuple[Tinc, Tinc, Tinc]:
    """Start hub h (TCPHolePunch off: a relay needs nothing new), then b and a.
    a has ConnectTo = b at a wrong address, b has no Address for a.
    a_smaller: a's name sorts before b's, so a starts the SPTPS handshake."""
    h = ctx.node(init=INIT)
    x = ctx.node(init=INIT + ("set TCPHolePunch yes\n" if a_punch else ""))
    y = ctx.node(init=INIT + ("set TCPHolePunch yes\n" if b_punch else ""))
    if a_punch == b_punch and (x.name < y.name) != a_smaller:
        x, y = y, x
    a, b = x, y
    cmd.exchange(a, b)
    # h's Port 0 becomes its real port only once it runs: export it after that
    h.start()
    cmd.exchange(a, h)
    cmd.exchange(b, h)
    # Nothing listens on port 1 of loopback: a's dial gets refused at once
    a.cmd("set", f"{b}.Address", "127.0.0.1 1")
    b.cmd("del", f"{a}.Address")
    a.cmd("add", "ConnectTo", h.name)
    a.cmd("add", "ConnectTo", b.name)
    b.cmd("add", "ConnectTo", h.name)

    b.add_script(h.script_up)
    b.start()
    b[h.script_up].wait()
    a.start()
    return h, a, b


def check_punch(h: Tinc, a: Tinc, b: Tinc) -> None:
    """a and b end up with one direct connection, at the addresses the hub saw."""
    log.info("%s asks, %s dials; %s starts SPTPS", a, b, min(a.name, b.name))

    log.info("the hub sees both at their listen ports: they dial out from them")
    wait_for("h sees a", lambda: connections(h, a) != [])
    check.equals([a.port], [port for port, _ in connections(h, a)])
    check.equals([b.port], [port for port, _ in connections(h, b)])

    wait_for(
        "a direct meta connection between a and b",
        lambda: connections(a, b) != [] and connections(b, a) != [],
        30,
    )
    a_log, b_log = read_log(a), read_log(b)
    check.is_in(f"TCP hole punch: asking {b}, we are at 127.0.0.1 port {a.port}", a_log)
    check.is_in(
        f"TCP hole punch: request from {a}, it is at 127.0.0.1 port {a.port}", b_log
    )
    check.is_in(
        f"TCP hole punch: answering {a}, we are at 127.0.0.1 port {b.port}", b_log
    )
    check.is_in(
        f"TCP hole punch: dialling {a} (127.0.0.1 port {a.port}) from our listen port",
        b_log,
    )
    check.is_in(f"TCP hole punch: direct connection with {b}", a_log)
    check.is_in(f"TCP hole punch: direct connection with {a}", b_log)
    # a never reached b by a plain dial: only port 1 was tried
    check.not_in(f"Trying to connect to {b} (127.0.0.1 port {b.port})", a_log)


def check_stable(a: Tinc, b: Tinc) -> None:
    """Exactly one connection, still up, both ends marked as a hole punch."""
    check.equals(
        [(b.port, STATUS_PUNCH)],
        [(p, s & STATUS_PUNCH) for p, s in connections(a, b)],
    )
    check.equals(
        [(a.port, STATUS_PUNCH)],
        [(p, s & STATUS_PUNCH) for p, s in connections(b, a)],
    )
    for one, other in ((a, b), (b, a)):
        text = read_log(one)
        check.equals(1, text.count(f"TCP hole punch: direct connection with {other}"))
        check.not_in(
            f"Closing connection with {other} (127.0.0.1 port {other.port})", text
        )

    log.info("a's next hop to b is b itself, not h")
    out, _ = a.cmd("dump", "reachable", "nodes")
    check.true(re.search(rf"^{b} id .* nexthop {b} ", out, re.M))


def test_punch(ctx_first: Test, ctx_second: Test) -> None:
    """Both ends on, with either name order: the end that accepted the punch
    connection must still take the SPTPS role its name gives it."""
    first = setup(ctx_first, True, True, a_smaller=True)
    second = setup(ctx_second, True, True, a_smaller=False)
    check_punch(*first)
    check_punch(*second)
    time.sleep(4)
    check_stable(*first[1:])
    check_stable(*second[1:])


def test_off(ctx_off: Test, ctx_half: Test) -> None:
    """Off on both: no punch, a dials b at the address it learned from the hub.
    On at a only: b ignores a's request."""
    h, a, b = setup(ctx_off, False, False)
    h2, a2, b2 = setup(ctx_half, True, False)

    # The first round may come before the hub has told a about b, the next one has b's
    # address: without TCPHolePunch every round dials all known addresses
    wait_for(
        "a plain direct connection between a and b",
        lambda: connections(a, b) != [] and connections(b, a) != [],
        30,
    )
    wait_for(
        "b2 ignores a2's request",
        lambda: f"TCP hole punch: ignoring the request of {a2}, TCPHolePunch is off"
        in read_log(b2),
    )
    time.sleep(2)

    log.info("off: the hub sees a at an ephemeral port, a plain connection, no punch")
    check.not_in(a.port, [port for port, _ in connections(h, a)])
    check.equals([(b.port, 0)], [(p, s & STATUS_PUNCH) for p, s in connections(a, b)])
    check.not_in(a.port, [port for port, _ in connections(b, a)])
    check.is_in(f"Trying to connect to {b} (127.0.0.1 port {b.port})", read_log(a))
    check.not_in("TCP hole punch", read_log(a))
    check.not_in("TCP hole punch", read_log(b))

    log.info("on at a only: a asks, b ignores it, no direct connection")
    check.equals([a2.port], [port for port, _ in connections(h2, a2)])
    check.equals([], connections(a2, b2))
    check.is_in(f"TCP hole punch: asking {b2}", read_log(a2))
    check.not_in("TCP hole punch: dialling", read_log(b2))


with Test("TCPHolePunch, asker first") as c1, Test("TCPHolePunch, asker second") as c2:
    test_punch(c1, c2)

with Test("TCPHolePunch off") as off_ctx, Test("TCPHolePunch on one end") as half_ctx:
    test_off(off_ctx, half_ctx)
