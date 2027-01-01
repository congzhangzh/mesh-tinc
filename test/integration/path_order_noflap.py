#!/usr/bin/env python3
"""Test PathOrder guard G2: a working meta connection is never
replaced just to change its family while the data runs on a udp entry.

No PathOrder: the default, udp6, udp4, tcp6, tcp4. a knows b at ::1 and at 127.0.0.1;
TCP to ::1 is blocked (ip6tables), so a's meta connection is in IPv4 while its data
runs on udp6. Over three re-check periods (3 x 60 s) a never re-dials b and the meta
connection never moves: no edge flap for the mesh to see.

Needs root in a namespace of its own (`unshare -rn`, lo up) for ip6tables; skipped
otherwise. Run it one test at a time: the rule holds for the whole namespace.
"""

import os
import subprocess as subp
import sys
import time

from testlib import check
from testlib.capture import can_capture
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import INIT_ORDER, arrives, pair, path_in_use
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

IP6TABLES = "/usr/sbin/ip6tables"

if not can_capture() or not os.path.exists(IP6TABLES):
    log.info("skipped: needs root in a namespace of its own and ip6tables")
    sys.exit(EXIT_SKIP)


def test_no_flap(ctx: Test) -> None:
    """Data on udp6, meta in IPv4: no re-dial in 3 re-check periods."""
    a, b, sender = pair(ctx, init=INIT_ORDER)
    rule = ["OUTPUT", "-p", "tcp", "-d", "::1", "--dport", str(b.port), "-j", "REJECT"]
    try:
        subp.run([IP6TABLES, "-A"] + rule, check=True)
        a.start()
        wait_script(a, b.script_up)
        wait_for("data on udp6", lambda: path_in_use(a, b.name) == "udp6", 15)
        arrives(a, b)
        text = read_log(a)
        log.info(
            "meta connection: %s",
            [line for line in text.splitlines() if "activated" in line],
        )
        before = read_log(a).count("Established a second connection")
        log.info("G2: waiting three re-check periods (190 s) with data on udp6")
        time.sleep(190)
        text = read_log(a)
        redials = text.count("PathOrder: re-checking tcp")
        moves = text.count("Established a second connection") - before
        log.info(
            "G2: %d re-check dials, %d meta connection moves in 190 s", redials, moves
        )
        check.equals(0, redials)
        check.equals(0, moves)
        check.equals("udp6", path_in_use(a, b.name))
    finally:
        subp.run([IP6TABLES, "-D"] + rule, check=False)
        sender.stop()


with Test("PathOrder: no meta re-dial while data runs on udp") as context:
    test_no_flap(context)
