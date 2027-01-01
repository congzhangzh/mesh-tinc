#!/usr/bin/env python3
"""Test that a ConnectTo is kept alive when the peer's own connection came first.

spoke and hub both have a ConnectTo for each other. hub stops, so spoke's outgoing
waits for its retry; hub starts again and dials spoke first. spoke's retry then finds
it "Already connected" through a connection it did not make. Before this fix the
outgoing was left there with no connection and no timer: when hub later dropped that
connection and stopped dialling, spoke never dialled hub again. Now the connection
that is there carries spoke's outgoing, and spoke dials hub again once it is lost.
"""

import time

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, wait_for
from testlib.test import Test

INIT = "set AutoConnect no\nset LogLevel 5\n"


def test_incoming_first(ctx: Test) -> None:
    """spoke's ConnectTo dials again after hub's own connection to it is gone."""
    spoke = ctx.node(init=INIT)
    hub = ctx.node(init=INIT)
    spoke.start()
    hub.start()
    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    cmd.exchange(spoke, hub)
    spoke.cmd("add", "ConnectTo", hub.name)
    spoke.cmd("retry")
    spoke[hub.script_up].wait()

    log.info("hub stops; spoke's outgoing waits for its retry")
    skip = len(read_log(spoke))
    hub.cmd("stop")
    spoke[hub.script_down].wait()
    # Not a fixed time: on Windows a refused dial takes 2 s. If spoke still dials when hub
    # starts, its own dial may win, and there is no retry that finds hub's connection.
    retry = "Trying to re-establish outgoing connection"
    wait_for("spoke's failed round", lambda: retry in read_log(spoke)[skip:], 30)
    # Only now, so that the first connection was spoke's own
    hub.cmd("add", "ConnectTo", spoke.name)

    log.info("hub starts and dials spoke before spoke's retry does")
    hub.cmd("start")
    spoke[hub.script_up].wait()
    log.info("wait past spoke's retry (up to 10 s): it finds the connection hub made")
    time.sleep(12)
    check.is_in(f"Already connected to {hub}", read_log(spoke))

    log.info(
        "hub drops its ConnectTo: its reload closes the connection, hub no longer dials"
    )
    hub.cmd("del", "ConnectTo", spoke.name)
    hub.cmd("reload")
    spoke[hub.script_down].wait()
    start = time.monotonic()
    got = spoke[hub.script_up].wait(20)
    log.info("spoke dialled hub again after %.1f s", time.monotonic() - start)
    check.true(got is not None)


with Test("a ConnectTo outlives the peer's own connection") as context:
    test_incoming_first(context)
