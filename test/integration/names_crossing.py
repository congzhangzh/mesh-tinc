#!/usr/bin/env python3
"""Test that a name answered during the wait after crossing dials does not cut it short.

When the dials of two nodes crossed, the one whose name sorts last waits 3 seconds for the
other one. If it dialled in that time, the next two dials would cross too. So an answer
that comes meanwhile is used in the round that this wait starts, not before.
"""

import time

from crossing_dials import WAIT, let_both_go, pair, start_held

from testlib import check, dns
from testlib.dns import dials, when
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.test import Test
from testlib.util import append_line

stop_on_sigterm()
dns.own_names()
server = dns.Dns()
server.names = {"late.test": ["127.0.0.2"]}
server.held = {"late.test"}

with Test("an answer during the wait after crossing dials") as context:
    nodes = pair(context)
    second, relay = nodes.second, nodes.from_second
    # The relay does not listen there: this dial is refused, and only the log shows it
    append_line(
        second.sub("hosts", nodes.first.name), f"Address = late.test {relay.port}"
    )
    nodes.from_first.max_links = 1
    start_held(nodes)
    let_both_go(nodes)
    lost = time.monotonic()
    nodes.first.cmd("stop")
    time.sleep(0.5)
    skip = len(read_log(second))
    server.held = set()
    answered = when(second, "Looked up late.test", skip=skip) - lost
    check.greater(WAIT - 1.5, answered)
    time.sleep(0.5)
    check.equals([], dials(second, skip))
    check.equals(1, len(relay.links))

    wait_for("the second node's next dial", lambda: len(relay.links) > 1, WAIT + 5)
    took = relay.times[1] - lost
    log.info("answered after %.1f s, dialled after %.1f s", answered, took)
    # 3 s or more after the loss, which this test sees a little later than the node. That the
    # answer brought no dial with it, we know from above.
    check.greater(took, 1.5)
    check.greater(WAIT + 2, took)
    when(second, "Could not set up a meta connection", skip=skip)
    check.equals(1, dials(second, skip).count("127.0.0.2"))
    nodes.stop()
