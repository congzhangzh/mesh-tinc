#!/usr/bin/env python3
"""Test PathOrder's default order and guard G1.

No PathOrder anywhere. a (an fd device sending b's subnet a 600-byte packet every 0.2 s)
dials b, which it knows at ::1 and at 127.0.0.1; tinc's UDP discovery settings are the
defaults.

- Nothing set: the list in effect is the default, udp6, udp4, tcp6, tcp4; a's first data
  to b goes by IPv6 UDP within 15 s (capture: a's large frames to b all IPv6 UDP).
- IPv6 UDP blocked (ip6tables in the test's namespace): IPv4 UDP within 15 s.
- AddressFamily = ipv4: the mapped list (udp4, tcp4), tinc's own rules (legacy).
- G1: DataOverTCP for b in a's hosts/b: that pair keeps tinc's own rules, a's data to b
  stays inside the meta connection (no large UDP from a).

The captures and the block need root: run the test in a namespace of its own
(`unshare -rn`, lo up), one test at a time (a rule or a capture sees the whole
namespace). Without root the test checks the rest and skips the blocked case.
"""

import os
import subprocess as subp
import time

from testlib import check
from testlib.capture import Capture, can_capture
from testlib.log import log
from testlib.pathorder import (
    INIT_ORDER,
    arrives,
    large_frames,
    min_mtu,
    pair,
    path_in_use,
)
from testlib.pin import stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

SIZE = 600
BIG = 400
IP6TABLES = "/usr/sbin/ip6tables"


def first_data(
    ctx: Test, want: str, a_extra: str = "", block_udp6: bool = False
) -> None:
    """No PathOrder: a's data to b goes on want within 15 s of the meta connection."""
    a, b, sender = pair(ctx, init=INIT_ORDER, size=SIZE, a_extra=a_extra)
    try:
        if block_udp6:
            subp.run([IP6TABLES, "-A", "OUTPUT", "-p", "udp", "-j", "DROP"], check=True)
            log.info("IPv6 UDP blocked in the namespace")
        a.start()
        wait_script(a, b.script_up)
        start = time.monotonic()
        wait_for(f"a's data to b on {want}", lambda: path_in_use(a, b.name) == want, 15)
        if want.startswith("udp"):
            wait_for(
                f"a's MTU to b on {want} above {SIZE}",
                lambda: min_mtu(a, b.name) > SIZE + 100,
                max(1.0, 15 - (time.monotonic() - start)),
            )
        took = time.monotonic() - start
        log.info(
            "data on %s %.1f s after the meta connection (target 15 s)", want, took
        )
        check.true(took <= 15)
        arrives(a, b)
        counts = large_frames(a.port, b.port, BIG)
        log.info("captured: %s", counts)
        if counts:
            check.true(counts[want] >= 10)
            for entry, count in counts.items():
                if entry != want:
                    check.equals(0, count)
    finally:
        if block_udp6:
            subp.run([IP6TABLES, "-F", "OUTPUT"], check=True)
        sender.stop()


def test_address_family_ipv4(ctx: Test) -> None:
    """AddressFamily = ipv4: the mapped list, tinc's own rules."""
    a, b, sender = pair(ctx, init=INIT_ORDER, a_extra="set AddressFamily ipv4\n")
    try:
        a.start()
        wait_script(a, b.script_up)
        out, _ = a.cmd("info", b.name)
        log.info("a's info on b:\n%s", out)
        check.is_in(
            "Path order:   udp4, tcp4 "
            "(no PathOrder: what AddressFamily and DirectPath amount to)",
            out,
        )
        arrives(a, b)
        wait_for("a's data to b on udp4", lambda: path_in_use(a, b.name) == "udp4")
    finally:
        sender.stop()


def test_g1(ctx: Test) -> None:
    """G1: DataOverTCP for b: legacy for that pair, the data stays on TCP."""
    a, b, sender = pair(ctx, init=INIT_ORDER, size=SIZE)
    try:
        a.cmd("set", f"{b}.DataOverTCP", "yes")
        a.start()
        wait_script(a, b.script_up)
        arrives(a, b)
        out, _ = a.cmd("info", b.name)
        check.is_in("(no PathOrder: what AddressFamily and DirectPath amount to)", out)
        time.sleep(4)  # UDP discovery runs: the data must still not move to UDP
        # tinc's own rules still probe the MTU over UDP (DataOverTCP spares probes,
        # net_packet.c): those are not data. A data packet of SIZE bytes is a datagram
        # of SIZE + 33 bytes (SPTPS); its UDP length field counts the 8-byte header too.
        cap = Capture(f"(udp and src port {a.port}) or (tcp and dst port {b.port})")
        time.sleep(3)
        log.info("G1: path in use %s", path_in_use(a, b.name))
        check.true(path_in_use(a, b.name).startswith("tcp"))
        if cap.active:
            data_udp = cap.read(
                f"udp and src port {a.port} and udp[4:2] == {SIZE + 41}"
            )
            data_tcp = cap.read(f"tcp and dst port {b.port} and greater {BIG}")
            probes = cap.read(f"udp and src port {a.port} and greater {BIG}") - data_udp
            log.info(
                "G1 captured: %d UDP data, %d TCP data, %d large UDP probes",
                data_udp,
                data_tcp,
                probes,
            )
            check.equals(0, data_udp)
            check.true(data_tcp >= 10)
    finally:
        sender.stop()


with Test("PathOrder: the default, udp6 first") as context:
    first_data(context, "udp6")

if can_capture() and os.path.exists(IP6TABLES):
    with Test("PathOrder: the default, IPv6 UDP blocked") as context:
        first_data(context, "udp4", block_udp6=True)
else:
    log.info("skipped the blocked case: needs root in a namespace and ip6tables")

with Test("PathOrder: AddressFamily = ipv4") as context:
    test_address_family_ipv4(context)

with Test("PathOrder: DataOverTCP keeps the pair on TCP") as context:
    test_g1(context)
