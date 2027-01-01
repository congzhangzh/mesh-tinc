#!/usr/bin/env python3
"""Test how soon a spoke is back after its hub restarted.

The first dial comes at once, while the hub is still away. Before this change the second
came 5 s later, or 10 s, 15 s ... if the hub had restarted a moment ago already, as only
the answer to a regular PING, about a minute after the start, set the wait back.

- A connection that lasted WORKED seconds: the next rounds come about a second apart, so
  the spoke is back soon, also after the second and the third restart in a row.
- The hub's computer restarts, which takes LONG seconds: the waits do not grow meanwhile
  (for RESTART_TIME, 2 minutes), so the spoke is back within one of them.
- The hub stays away: only the first QUICK waits are short, then they are 5 s each.
- Both dial each other: one connection is there soon after a restart, and it stays.
- A connection that was lost sooner than that: the waits are the old ones, and they grow.
"""

import re
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases_together

stop_on_sigterm()

INIT = "set AutoConnect no\nset LogLevel 5\nset PingTimeout 3\n"
WORKED = 10  # WORKED_TIME in src/net.h
QUICK = 3  # QUICK_ROUNDS
AWAY = 1.0  # how long a restart of the hub takes
LONG = 30.0  # and one of its computer
# Two waits of 1 s, each with up to 0.5 s of jitter, and time to connect on a busy machine; less than one wait of 5 s
BACK = 4.0
# One wait of 5 s with its jitter, and time to connect
BACK_LONG = 6.5
WAIT = re.compile(r"Trying to re-establish outgoing connection in (\d+) seconds")


def waits(spoke: Tinc, skip: int) -> T.List[int]:
    """The waits between the rounds of dials after the first skip characters of the log."""
    return [int(x) for x in WAIT.findall(read_log(spoke)[skip:])]


def connect(ctx: Test, both: bool = False) -> T.Tuple[Tinc, Tinc]:
    """A spoke that is connected to its hub. both: the hub dials the spoke, too."""
    hub, spoke = ctx.node(init=INIT), ctx.node(init=INIT)
    hub.start()
    cmd.exchange(spoke, hub)
    spoke.cmd("add", "ConnectTo", hub.name)
    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    spoke.start()
    spoke[hub.script_up].wait()
    if both:
        hub.cmd("set", f"{spoke}.Port", str(spoke.port))
        hub.cmd("add", "ConnectTo", spoke.name)
    return hub, spoke


def restart(hub: Tinc, spoke: Tinc, away: float = AWAY) -> float:
    """Restart the hub. How many seconds after its start is the spoke back?"""
    hub.cmd("stop")
    spoke[hub.script_down].wait()
    time.sleep(away)
    hub.cmd("start")
    start = time.monotonic()
    check.true(spoke[hub.script_up].wait(30) is not None)
    return time.monotonic() - start


def test_restarts(ctx: Test) -> None:
    """The connection had worked each time."""
    hub, spoke = connect(ctx)
    for number in range(3):
        time.sleep(WORKED + 1)
        skip = len(read_log(spoke))
        took = restart(hub, spoke)
        log.info(
            "restart %d: back after %.1f s, waits %s", number, took, waits(spoke, skip)
        )
        check.true(took < BACK)


def test_hub_stays_away(ctx: Test) -> None:
    """Nobody is asked every second for long."""
    hub, spoke = connect(ctx)
    time.sleep(WORKED + 1)
    skip = len(read_log(spoke))
    hub.cmd("stop")
    wait_for("the rounds", lambda: len(waits(spoke, skip)) >= QUICK + 3, 40)
    got = waits(spoke, skip)[: QUICK + 3]
    log.info("waits: %s", got)
    check.equals([1] * QUICK + [5] * 3, got)


def test_computer_restarts(ctx: Test) -> None:
    """It takes longer, and the spoke goes on asking."""
    hub, spoke = connect(ctx)
    time.sleep(WORKED + 1)
    skip = len(read_log(spoke))
    took = restart(hub, spoke, LONG)
    log.info("back after %.1f s, waits %s", took, waits(spoke, skip))
    check.true(took < BACK_LONG)


def test_short_connections(ctx: Test) -> None:
    """The hub drops the spoke again and again, or is started again and again."""
    hub, spoke = connect(ctx)
    skip = len(read_log(spoke))
    for _ in range(2):
        time.sleep(2)
        restart(hub, spoke)
    got = waits(spoke, skip)
    log.info("waits: %s", got)
    check.equals([5, 10], got)


def test_both_dial(ctx: Test) -> None:
    """The short waits do not make two nodes replace each other's connections again and again."""
    hub, spoke = connect(ctx, both=True)
    time.sleep(WORKED + 1)
    took = restart(hub, spoke)
    log.info("back after %.1f s", took)
    check.true(took < BACK)
    # Its log ends with the restart. Before that it dialled the spoke, or found that the spoke had been faster.
    said = read_log(hub)
    check.true(
        any(
            f"{word} to {spoke}" in said
            for word in ("Trying to connect", "Already connected")
        )
    )
    skip = len(read_log(spoke))
    time.sleep(WORKED + 2)
    check.not_in("Closing connection with", read_log(spoke)[skip:])
    check.equals([], waits(spoke, skip))


run_cases_together(
    {
        "back soon after each restart": test_restarts,
        "the hub's computer restarts": test_computer_restarts,
        "the hub stays away": test_hub_stays_away,
        "both dial": test_both_dial,
        "the waits grow when connections do not last": test_short_connections,
    }
)
