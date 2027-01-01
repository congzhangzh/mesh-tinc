#!/usr/bin/env python3

"""Test the TCP receiving knobs TCPPull and TCPPassive."""

import time

from testlib import check, cmd
from testlib.log import log
from testlib.pin import TIMERS, read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

# do_autoconnect() runs from the 5 s periodic handler
AUTOCONNECT_ROUNDS = 13


def test_passive_off(ctx: Test) -> None:
    """TCPPassive = no on c for a: c refuses a's meta connection."""
    c = ctx.node(init=TIMERS)
    c.start()
    a = ctx.node(init=TIMERS)
    cmd.exchange(a, c)
    a.cmd("add", "ConnectTo", c.name)
    c.cmd("set", f"{a}.TCPPassive", "no")
    c.cmd("reload")
    a.start()

    wait_for(
        "c refuses a",
        lambda: f"Peer {a} (127.0.0.1" in read_log(c)
        and "not allowed to connect to us (TCPPassive = no)" in read_log(c),
    )
    out, _ = c.cmd("dump", "connections")
    check.not_in(f"{a} at ", out)

    log.info("control: with TCPPassive = yes the connection is accepted")
    a.add_script(c.script_up)
    c.cmd("set", f"{a}.TCPPassive", "yes")
    c.cmd("reload")
    a.cmd("retry")
    wait_script(a, c.script_up)


def test_pull_off(ctx: Test) -> None:
    """a knows c without an Address, only through b's edge (pull) and its cache."""
    b = ctx.node(init=TIMERS)
    b.start()
    a = ctx.node(init=TIMERS + "set AutoConnect yes\n")
    c = ctx.node(init=TIMERS)
    cmd.exchange(a, b)
    cmd.exchange(c, b)
    cmd.exchange(a, c)
    a.cmd("del", f"{c}.Address")
    a.cmd("add", "ConnectTo", b.name)
    c.cmd("add", "ConnectTo", b.name)
    c.start()

    log.info("control: a dials c at the address from b's edge, which seeds cache/c")
    a.add_script(c.script_up)
    a.start()
    wait_script(a, c.script_up, 40)
    wait_for(
        "a's direct meta connection to c",
        lambda: f"Trying to connect to {c}" in read_log(a)
        and f"{c} at " in a.cmd("dump", "connections")[0],
        40,
    )

    log.info(
        "TCPPull = no: a never dials c again, neither from the cache nor from the edge"
    )
    a.cmd("set", f"{c}.TCPPull", "no")
    dials = read_log(a).count(f"Trying to connect to {c}")
    autos = read_log(a).count(f"Autoconnecting to {c}")
    # A reload closes the connection to a node whose host file changed
    a.cmd("reload")
    wait_for(
        "a's direct connection to c closed",
        lambda: f"{c} at " not in a.cmd("dump", "connections")[0],
    )
    time.sleep(AUTOCONNECT_ROUNDS)
    text = read_log(a)
    check.equals(dials, text.count(f"Trying to connect to {c}"))
    check.equals(autos, text.count(f"Autoconnecting to {c}"))
    check.not_in(f"{c} at ", a.cmd("dump", "connections")[0])
    out, _ = a.cmd("dump", "reachable", "nodes")
    check.is_in(f"{c} id ", out)


def connect_to_unknown(ctx: Test, pull: bool) -> str:
    """a adds ConnectTo = c once c is reachable through b; c has no Address in a's hosts/c.
    Return a's log."""
    b = ctx.node(init=TIMERS)
    b.start()
    a = ctx.node(init=TIMERS)
    c = ctx.node(init=TIMERS)
    cmd.exchange(a, b)
    cmd.exchange(c, b)
    cmd.exchange(a, c)
    a.cmd("del", f"{c}.Address")
    if not pull:
        a.cmd("set", f"{c}.TCPPull", "no")
    a.cmd("add", "ConnectTo", b.name)
    c.cmd("add", "ConnectTo", b.name)
    c.start()
    a.add_script(c.script_up)
    a.start()
    wait_script(a, c.script_up, 40)

    # The cache of c is opened now, so it looks at the edges (it does that once per reset)
    a.cmd("add", "ConnectTo", c.name)
    wait_for(
        "a tries c",
        lambda: f"Trying to connect to {c}" in read_log(a)
        or f"Could not set up a meta connection to {c}" in read_log(a),
    )
    time.sleep(1)
    return read_log(a).replace(c.name, "C")


def test_pull_off_connect_to(ctx_on: Test, ctx_off: Test) -> None:
    """ConnectTo dials the edge address; with TCPPull = no it finds nothing to dial."""
    on = connect_to_unknown(ctx_on, True)
    check.is_in("Trying to connect to C", on)

    off = connect_to_unknown(ctx_off, False)
    check.not_in("Trying to connect to C", off)
    check.is_in("Could not set up a meta connection to C", off)


with Test("TCPPassive = no") as context:
    test_passive_off(context)

with Test("TCPPull = no") as context:
    test_pull_off(context)

with Test("ConnectTo control") as on_ctx, Test(
    "TCPPull = no with ConnectTo"
) as off_ctx:
    test_pull_off_connect_to(on_ctx, off_ctx)
