#!/usr/bin/env python3
"""Test PathOrder stage 2, fallback and return.

Both parts take IPv6 away from the loopback (`ip -6 addr del ::1/128 dev lo`) and give
it back, so the test needs root in a network namespace of its own (`unshare -rn`, lo up);
without it the test is skipped. tinc's UDP discovery settings stay at their defaults:
the timers measured are the order's own (5 s step, 15 s down, 60 s re-check).

1. UDP: a's PathOrder = udp6, udp4, tcp4 (a dials b over IPv4, its tcp
   entry's family). Data on udp6; IPv6 removed: on udp4 within 30 s, the log
   showing udp6 down after 15 s without an answer; the re-check 60 s later gets no
   answer in its step of 5 s; IPv6 back: data on udp6 again within 120 s, at a
   re-check 60 s after the previous one.
2. TCP family switch and a third party: a's PathOrder = tcp6, tcp4. a starts
   while IPv6 is away and dials b over IPv4; c (a sender) dials a only and sends to b.
   IPv6 back: within 120 s a re-dials b over IPv6 and the meta connection moves there
   (the edge a-b changes for the whole mesh). c's packets to b, counted at both ends
   across the switch, all arrive.
"""

import os
import re
import subprocess as subp
import sys
import time

from testlib import check, cmd
from testlib.const import EXIT_SKIP
from testlib.log import log
from testlib.pathorder import INIT_ORDER, Sender, arrives, field, pair, path_in_use
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()

if os.geteuid() != 0:
    log.info("skipped: needs root in a namespace of its own (unshare -rn) for ip addr")
    sys.exit(EXIT_SKIP)


def has_ipv6_loopback() -> bool:
    """Whether the loopback has its ::1 now."""
    try:
        with open("/proc/net/if_inet6", encoding="utf-8") as f:
            return "00000000000000000000000000000001" in f.read()
    except OSError:
        return False


def ipv6_loopback(up: bool) -> None:
    """Give the loopback its ::1, or take it away."""
    subp.run(
        ["ip", "-6", "addr", "add" if up else "del", "::1/128", "dev", "lo"],
        check=True,
    )
    log.info("::1 %s the loopback", "back on" if up else "taken off")


def seconds(pattern: str, text: str) -> list:
    """Every number of seconds the log gives in lines matching pattern (one group)."""
    return [float(m) for m in re.findall(pattern, text)]


def wait_log(node, what: str, pattern: str, timeout: float) -> float:
    """Wait for a line matching pattern in node's log; return how long it took."""
    start = time.monotonic()
    wait_for(what, lambda: re.search(pattern, read_log(node)) is not None, timeout)
    return time.monotonic() - start


def test_udp(ctx: Test) -> None:
    """udp6 dies: udp4 within 30 s; it comes back: udp6 within 120 s."""
    a, b, sender = pair(ctx, init=INIT_ORDER)
    try:
        a.cmd("set", "PathOrder", "udp6, udp4, tcp4")
        a.start()
        wait_script(a, b.script_up)
        wait_for("data on udp6", lambda: path_in_use(a, b.name) == "udp6", 15)
        arrives(a, b)

        ipv6_loopback(False)
        start = time.monotonic()
        wait_for("data on udp4", lambda: path_in_use(a, b.name) == "udp4", 40)
        took = time.monotonic() - start
        log.info("data on udp4 %.1f s after ::1 went (target 30 s)", took)
        check.true(took <= 30)
        arrives(a, b)
        down = seconds(rf"udp6 to {b} is down: no answer for ([\d.]+) s", read_log(a))
        log.info("udp6 down after %s s without an answer (target 15 s)", down)
        check.equals(1, len(down))
        check.true(15 <= down[0] <= 17)

        # Keep IPv6 away through one re-check, so that its step is measured too
        wait_log(
            a,
            "the first re-check's step to end",
            r"udp6 to \S+: no answer in a step",
            70,
        )
        text = read_log(a)
        steps = seconds(r"udp6 to \S+: no answer in a step of ([\d.]+) s", text)
        rechecks = seconds(r"trying udp6 to \S+ for 5 s \(re-check, ([\d.]+) s", text)
        log.info(
            "re-check %s s after going down, its step %s s (targets 60, 5)",
            rechecks,
            steps,
        )
        check.true(59.5 <= rechecks[0] <= 61.5)
        check.true(5 <= steps[-1] <= 6.5)

        ipv6_loopback(True)
        start = time.monotonic()
        wait_for(
            "data back on udp6",
            lambda: path_in_use(a, b.name) == "udp6",
            130,
        )
        took = time.monotonic() - start
        rechecks = seconds(
            r"trying udp6 to \S+ for 5 s \(re-check, ([\d.]+) s", read_log(a)
        )
        log.info(
            "data back on udp6 %.1f s after ::1 came back (target 120 s); re-checks %s s apart",
            took,
            rechecks,
        )
        check.true(took <= 120)
        check.true(all(59.5 <= r <= 61.5 for r in rechecks))
        arrives(a, b)
    finally:
        sender.stop()
        if not has_ipv6_loopback():
            ipv6_loopback(True)


def test_tcp_switch(ctx: Test) -> None:
    """tcp4 in use, tcp6 first comes back: the meta connection moves within 120 s,
    and c, which sends to b through the mesh, loses nothing."""
    a, b, sender = pair(ctx, init=INIT_ORDER)
    third = Sender("10.98.3.1", "10.98.2.1")
    try:
        a.cmd("set", "PathOrder", "tcp6, tcp4")
        c = ctx.node(
            init=INIT_ORDER
            + f"set DeviceType fd\nset Device {third.path}\nadd Subnet 10.98.3.1/32\n"
        )
        c.cmd("set", "Address", "127.0.0.1")

        ipv6_loopback(False)
        a.start()
        wait_script(a, b.script_up)
        check.equals("tcp4", path_in_use(a, b.name))
        log.info(
            "a dialled b over IPv4: %s",
            "::1 failed first" if f"{b} (::1" in read_log(a) else "::1 not tried",
        )

        # a's host file carries its port only now that it runs
        cmd.exchange(c, a)
        cmd.exchange(c, b)
        c.cmd("add", "ConnectTo", a.name)
        c.add_script(a.script_up)
        c.start()
        wait_script(c, a.script_up)
        arrives(c, b, 30)
        log.info("c's packets to b go %s", path_in_use(c, b.name))

        ipv6_loopback(True)
        third.paused = True
        time.sleep(1)
        tx0, rx0 = field(c, b.name, "tx"), field(b, c.name, "rx")
        third.paused = False

        took = wait_log(
            a,
            "the meta connection with b to move to IPv6",
            rf"the meta connection with {b} is now in ipv6 \(was ipv4\)",
            130,
        )
        log.info(
            "meta connection a-b in ipv6 %.1f s after ::1 came back (target 120 s)",
            took,
        )
        check.true(took <= 120)
        check.is_in(f"re-checking tcp6 to {b}: dialling ::1", read_log(a))
        time.sleep(5)
        third.paused = True
        time.sleep(2)
        tx1, rx1 = field(c, b.name, "tx"), field(b, c.name, "rx")
        sent, got = tx1 - tx0, rx1 - rx0
        log.info(
            "third party: c sent b %d packets across the switch, b received %d",
            sent,
            got,
        )
        check.greater(sent, 20)
        check.equals(sent, got)
        check.equals("tcp6", path_in_use(a, b.name))
        unreachable = re.findall(rf"Node {b} \S* ?became unreachable", read_log(c))
        log.info("c's log on b becoming unreachable: %s", unreachable or "nothing")
        check.equals([], unreachable)
    finally:
        third.stop()
        sender.stop()


with Test("PathOrder: udp fallback and return") as context:
    test_udp(context)

with Test("PathOrder: tcp family switch, a third party loses nothing") as context:
    test_tcp_switch(context)
