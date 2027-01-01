#!/usr/bin/env python3
"""Test that a node remembers the port its peer listens on, not the one it dialled from.

spoke and hub both have a ConnectTo for each other, but only hub's dial can succeed: the
name spoke has for hub does not resolve. hub's connection then carries spoke's outgoing,
and once it has answered a PING spoke remembers where hub is. Before this fix that was the
address of the connection, with the random port hub had dialled from. Nobody listens
there: the next dial was wasted, and where a firewall drops such packets it took
PingTimeout seconds.
"""

import re

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

INIT = "set AutoConnect no\nset LogLevel 5\n"
NO_NAME = "hub.invalid"  # RFC 6761: never resolves


def test_port(ctx: Test) -> None:
    """After hub's connection is lost, spoke dials hub's listening port."""
    spoke = ctx.node(init=INIT + "set PingInterval 2\n")
    hub = ctx.node(init=INIT)
    spoke.start()
    hub.start()
    cmd.exchange(spoke, hub)
    hub.cmd("stop")
    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    spoke.cmd("set", f"{hub}.Address", NO_NAME)
    spoke.cmd("add", "ConnectTo", hub.name)
    wait_for("spoke's failed round", lambda: "Trying to re-est" in read_log(spoke))

    log.info("hub dials spoke, and spoke's retry finds that connection")
    hub.cmd("add", "ConnectTo", spoke.name)
    hub.cmd("start")
    wait_script(spoke, hub.script_up)
    adopted = f"Already connected to {hub}"
    wait_for("spoke's retry", lambda: adopted in read_log(spoke))
    skip = read_log(spoke).rindex(adopted)
    pong = f"Got PONG from {hub}"
    wait_for("an answered PING", lambda: read_log(spoke).count(pong, skip) > 1)
    came_from = re.findall(rf"{pong} \(\S+ port (\d+)\)", read_log(spoke))[-1]
    log.info("hub listens on port %d, it dialled from %s", hub.port, came_from)
    check.true(came_from != str(hub.port))

    skip = len(read_log(spoke))
    hub.cmd("stop")
    wait_script(spoke, hub.script_down)
    failed = f"Could not set up a meta connection to {hub}"
    wait_for("the failed round", lambda: failed in read_log(spoke)[skip:])
    dialled = re.findall(
        r"Trying to connect to \S+ \(\S+ port (\d+)\)", read_log(spoke)[skip:]
    )
    log.info("spoke dialled the ports %s", dialled)
    check.equals(str(hub.port), dialled[0])
    check.not_in(came_from, dialled)


with Test("the remembered port is the one the peer listens on") as context:
    test_port(context)
