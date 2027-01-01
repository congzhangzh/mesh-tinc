#!/usr/bin/env python3
"""Test that a spoke always dials its hub again after the hub restarts.

The mesh case: a spoke whose only ConnectTo is the hub, the pair set
to TCP only (DataOverTCP = yes in each side's copy of the other, so under
PathOrder's default the pair keeps tinc's own rules). The hub restarts while they
are connected, once, then twice within a few seconds; each time the spoke must
reach it again by itself. Then the hub drops each reconnect as soon as it is up
(one was reset 8 s after it came back): the spoke must dial again within tinc's
backoff, every time: an outgoing is never left without a retry.
"""

import time

from testlib import check, cmd
from testlib.log import log
from testlib.proc import Tinc
from testlib.test import Test

# AutoConnect off: only the spoke's ConnectTo dials
INIT = "set AutoConnect no\nset LogLevel 5\nset PingTimeout 3\n"


def restart(hub: Tinc) -> None:
    """Stop the hub and start it again on its port."""
    hub.cmd("stop")
    hub.cmd("start")


def wait_up(spoke: Tinc, hub: Tinc, what: str, timeout: float = 30) -> None:
    """Wait until the spoke's hosts/HUB-up script has run again."""
    start = time.monotonic()
    got = spoke[hub.script_up].wait(timeout)
    took = time.monotonic() - start
    log.info("%s: %s after %.1f s", what, "reached" if got else "NOT reached", took)
    check.true(got is not None)


def test_hub_restart(ctx: Test) -> None:
    """The spoke dials the hub again after each restart."""
    hub = ctx.node(init=INIT)
    spoke = ctx.node(init=INIT)
    hub.start()
    spoke.start()
    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    cmd.exchange(spoke, hub)
    spoke.cmd("add", "ConnectTo", hub.name)
    spoke.cmd("set", f"{hub}.DataOverTCP", "yes")
    hub.cmd("set", f"{spoke}.DataOverTCP", "yes")
    hub.cmd("reload")
    spoke.cmd("reload")
    spoke.cmd("retry")
    wait_up(spoke, hub, "first connection")

    log.info("the hub restarts")
    restart(hub)
    spoke[hub.script_down].wait()
    wait_up(spoke, hub, "after one restart")

    log.info("the hub restarts twice, the second time soon after the spoke is back")
    restart(hub)
    spoke[hub.script_down].wait()
    wait_up(spoke, hub, "after the first of two restarts")
    time.sleep(1)
    restart(hub)
    spoke[hub.script_down].wait()
    wait_up(spoke, hub, "after the second of two restarts")

    for gap in (8,):
        log.info("restart %s s after the spoke is back", gap)
        time.sleep(gap)
        restart(hub)
        spoke[hub.script_down].wait()
        wait_up(spoke, hub, f"after a restart {gap} s in")

    log.info(
        "the first reconnect gets reset: the hub drops the spoke as soon as it is back"
    )
    for cycle in range(3):
        hub.cmd("disconnect", spoke.name)
        spoke[hub.script_down].wait()
        # tinc's backoff grows by 5 s per try until a PONG resets it (pong_h), so
        # the third try may come 15 s (plus jitter) after the reset
        wait_up(spoke, hub, f"after reset {cycle + 1} of 3", timeout=30)

    out, _ = spoke.cmd("dump", "connections")
    check.is_in(f"{hub} at ", out)


with Test("a spoke dials its tcp_only hub again after the hub restarts") as context:
    test_hub_restart(context)
