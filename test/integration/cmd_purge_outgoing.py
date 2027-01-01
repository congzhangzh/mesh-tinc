#!/usr/bin/env python3
"""Test that `tinc purge` frees no node an outgoing connection (ConnectTo) points at.

foo dials bar (ConnectTo, AutoConnect no). bar stops; foo purges while its dial to bar
may still be in progress, reloads (try_outgoing_connections() reads each outgoing's
node), and outlives the retry timer (setup_outgoing_connection() reads it again).
Before the fix, purge freed bar while foo's outgoing still pointed at it: tincd read
freed memory on the next dial, reload or retry (a crash on macOS, where freed memory
reads as zero; AddressSanitizer reports it on Linux). bar must still be a node after
the purge, foo must still run, and foo must reach bar again once bar is back.
"""

import time

from testlib import check, cmd
from testlib.log import log
from testlib.proc import Tinc
from testlib.test import Test


def init(ctx: Test) -> Tinc:
    """A node that dials only what ConnectTo names."""
    return ctx.node(init="set AutoConnect no")


def node_names(node: Tinc) -> list:
    """The names in `dump nodes`."""
    out, _ = node.cmd("dump", "nodes")
    return [line.split()[0] for line in out.splitlines() if line]


def test_purge_keeps_dialled_node(foo: Tinc, bar: Tinc) -> None:
    """purge, reload and the retry timer with an outgoing to an unreachable node."""
    foo.start()
    bar.start()
    foo.add_script(bar.script_up)
    foo.add_script(bar.script_down)
    cmd.exchange(foo, bar)  # after the start: the host files carry the ports
    foo.cmd("add", "ConnectTo", bar.name)
    foo.cmd("retry")
    foo[bar.script_up].wait()

    log.info("bar stops; foo purges right away, its dial to bar may still run")
    bar.cmd("stop")
    foo[bar.script_down].wait()
    foo.cmd("purge")
    check.is_in(bar.name, node_names(foo))

    log.info("reload: the outgoing's node is read again")
    foo.cmd("reload")
    check.is_in(bar.name, node_names(foo))

    log.info("past the retry timer (5 s): foo dials bar again and still runs")
    time.sleep(6)
    foo.cmd("pid")
    check.is_in(bar.name, node_names(foo))

    log.info("bar is back: foo's ConnectTo reaches it")
    bar.cmd("start")  # on its old port: start() wrote it into bar's tinc.conf
    foo.cmd("retry")
    foo[bar.script_up].wait()


with Test("purge keeps the nodes outgoing connections dial") as context:
    test_purge_keeps_dialled_node(init(context), init(context))
