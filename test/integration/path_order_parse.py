#!/usr/bin/env python3
"""Test how tincd reads PathOrder, on one node that peers never reach.

- No PathOrder: `dump nodes` lines are as before (no path fields shown); `tinc info`
  shows what AddressFamily and DirectPath amount to.
- A node-wide list in tinc.conf: in effect, its families only (no IPv6 listener).
- A bad node-wide list, a list given twice, a list in hosts/MYSELF: tincd always starts;
  the bad one is ignored and shown as such, conf.d wins over tinc.conf, hosts/MYSELF is
  ignored.
- Per-peer lists: cut to the node-wide families (the list, or AddressFamily), ignored when
  nothing is left or when bad; they replace DirectPath.
- A list whose families leave no listen address: ignored, tincd still listens.
- A reload that removes the list: back to no PathOrder.
"""

import os
import subprocess as subp
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.path import TINC_PATH, TINCD_PATH
from testlib.pin import check_doubled_levels, read_log, stop_on_sigterm
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

INIT = """
    set DeviceType dummy
    set AutoConnect no
    set LogLevel 1
"""


def dump_line(node: Tinc, name: str) -> str:
    """The line of `dump nodes` for name."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        if line.split(" ", 1)[0] == name:
            return line
    raise RuntimeError(f"{name} not in dump nodes of {node}")


def info(node: Tinc, name: str) -> str:
    """`tinc info name` on node."""
    out, _ = node.cmd("info", name)
    return out


def peers(ctx: Test, node: Tinc, count: int) -> T.List[Tinc]:
    """count peers whose host files node has; they never run."""
    result = []
    for _ in range(count):
        peer = ctx.node(init=INIT)
        cmd.exchange(node, peer)
        result.append(peer)
    return result


DEFAULT = "udp6,udp4,tcp6,tcp4"  # as dump nodes shows it
DEFAULT_INFO = "udp6, udp4, tcp6, tcp4"  # as tinc info shows it


def test_default(ctx: Test) -> None:
    """Nothing set, or AddressFamily = any: the default order (v1.2); a pair with an old
    option keeps tinc's own rules (v1.3 G1)."""
    for extra in ("", "set AddressFamily any\n"):
        foo = ctx.node(init=INIT + extra)
        group = peers(ctx, foo, 2)
        bar, baz = group[0], group[1]
        foo.cmd("set", f"{baz}.DataOverTCP", "yes")
        foo.start()
        try:
            check.true(
                dump_line(foo, foo.name).endswith(f" path default:{DEFAULT} using -")
            )
            check.is_in(f"Path order:   {DEFAULT_INFO} (default)", info(foo, bar.name))
            log.info("DataOverTCP for baz: legacy for that pair")
            check.not_in(" path ", dump_line(foo, baz.name))
            check.is_in(
                "(no PathOrder: what AddressFamily and DirectPath amount to)",
                info(foo, baz.name),
            )
        finally:
            foo.cmd("stop")


def test_legacy(ctx: Test) -> None:
    """An old option set: the dump lines as before, info shows the mapped list."""
    foo = ctx.node(init=INIT + "set AddressFamily ipv4\n")
    bar = peers(ctx, foo, 1)[0]
    foo.cmd("set", f"{bar}.DirectPath", "tcp")
    foo.start()
    try:
        log.info("no path fields in dump nodes without PathOrder")
        check.not_in(" path ", dump_line(foo, foo.name))
        check.not_in(" path ", dump_line(foo, bar.name))
        log.info("info shows what AddressFamily and DirectPath amount to")
        check.is_in(
            "Path order:   udp4, tcp4 "
            "(no PathOrder: what AddressFamily and DirectPath amount to)",
            info(foo, foo.name),
        )
        check.is_in(
            "Path order:   tcp4 (no PathOrder: what AddressFamily and DirectPath amount to)",
            info(foo, bar.name),
        )
    finally:
        foo.cmd("stop")


def test_node_wide(ctx: Test) -> None:
    """A good node-wide list: in effect, IPv4 only, replaces AddressFamily."""
    foo = ctx.node(init=INIT + "set AddressFamily any\n")
    foo.cmd("set", "PathOrder", "UDP4 tcp4")
    foo.start()
    try:
        check.true(dump_line(foo, foo.name).endswith(" path node:udp4,tcp4 using -"))
        check.is_in(
            "Path order:   udp4, tcp4 (PathOrder in tinc.conf or conf.d)",
            info(foo, foo.name),
        )
        text = read_log(foo)
        check.is_in("PathOrder replaces AddressFamily", text)
        log.info("no IPv6 listener")
        check.not_in("Listening on ::", text)
        check.is_in("Listening on 0.0.0.0", text)
    finally:
        foo.cmd("stop")


def test_bad_node_wide(ctx: Test) -> None:
    """Bad lists never stop tincd: logged, ignored, shown."""
    # ipv6-udp: the names before v1.4, refused (no aliases)
    for value in ("udp4, udp4", "udp5", ",", "ipv6-udp, ipv4-udp"):
        log.info("node-wide PathOrder = %r", value)
        foo = ctx.node(init=INIT)
        foo.cmd("set", "PathOrder", value)
        foo.start()
        try:
            check.is_in("is not a list of udp4", read_log(foo))
            check.is_in("!bad using -", dump_line(foo, foo.name))
            text = info(foo, foo.name)
            check.is_in("PathOrder ignored: not a valid list", text)
            log.info("ignored: tinc runs as without it, i.e. on the default order")
            check.is_in(f"Path order:   {DEFAULT_INFO} (default)", text)
        finally:
            foo.cmd("stop")


def test_twice_and_myself(ctx: Test) -> None:
    """tinc.conf and conf.d: conf.d wins, the log names both; hosts/MYSELF is ignored."""
    foo = ctx.node(init=INIT)
    foo.cmd("set", "PathOrder", "udp4")
    foo.cmd("set", f"{foo}.PathOrder", "udp6")
    os.mkdir(foo.sub("conf.d"))
    with open(foo.sub("conf.d", "mesh.conf"), "w", encoding="utf-8") as file:
        file.write("PathOrder = tcp4, tcp6\n")
    foo.start()
    try:
        text = read_log(foo)
        check.is_in("PathOrder is given more than once: using", text)
        check.is_in("mesh.conf line 1, ignoring", text)
        check.is_in("tinc.conf line", text)
        check.is_in("says how others reach this node, so it is ignored here", text)
        check.true(dump_line(foo, foo.name).endswith(" path node:tcp4,tcp6 using -"))
    finally:
        foo.cmd("stop")


def test_levels(ctx: Test) -> None:
    """A line in conf.d over one in tinc.conf is no warning, any other doubled line is."""
    check_doubled_levels(ctx.node(init=INIT), "PathOrder", "udp4", "tcp4")


def test_per_peer(ctx: Test) -> None:
    """Per-peer lists, cut to the node-wide families."""
    foo = ctx.node(init=INIT)
    foo.cmd("set", "PathOrder", "udp4, tcp4")
    nodes = peers(ctx, foo, 4)
    bar, baz, qux, quux = nodes[0], nodes[1], nodes[2], nodes[3]
    foo.cmd("set", f"{bar}.PathOrder", "udp6, udp4")
    foo.cmd("set", f"{baz}.PathOrder", "tcp6")
    foo.cmd("set", f"{qux}.PathOrder", "tcp")
    foo.cmd("set", f"{quux}.DirectPath", "tcp")
    foo.start()
    try:
        text = read_log(foo)
        log.info("bar: cut to IPv4")
        check.is_in(
            f"of {bar}: the entries outside this node's address families are left out",
            text,
        )
        check.is_in(
            "Path order:   udp4 (PathOrder in its host file)", info(foo, bar.name)
        )
        log.info("baz: nothing left, the node-wide list applies")
        out = info(foo, baz.name)
        check.is_in("Path order:   udp4, tcp4 (PathOrder in tinc.conf or conf.d)", out)
        check.is_in("PathOrder ignored: no entry in this node's address families", out)
        log.info("qux: bad, the node-wide list applies")
        out = info(foo, qux.name)
        check.is_in("Path order:   udp4, tcp4 (PathOrder in tinc.conf or conf.d)", out)
        check.is_in("PathOrder ignored: not a valid list", out)
        log.info("quux: the node-wide list replaces its DirectPath")
        check.is_in(f"PathOrder replaces DirectPath = tcp for {quux}", text)
        check.is_in(
            "Path order:   udp4, tcp4 (PathOrder in tinc.conf or conf.d)",
            info(foo, quux.name),
        )
    finally:
        foo.cmd("stop")


def test_cut_by_address_family(ctx: Test) -> None:
    """No node-wide list: a per-peer list is cut to AddressFamily's families."""
    foo = ctx.node(init=INIT + "set AddressFamily ipv6\n")
    bar = peers(ctx, foo, 1)[0]
    foo.cmd("set", f"{bar}.PathOrder", "udp4, tcp6")
    foo.start()
    try:
        check.is_in(
            "Path order:   tcp6 (PathOrder in its host file)", info(foo, bar.name)
        )
        check.is_in(" path host:tcp6 using ", dump_line(foo, bar.name))
        check.not_in(" path ", dump_line(foo, foo.name))
    finally:
        foo.cmd("stop")


def test_no_listen(ctx: Test) -> None:
    """Families that leave no listen address: the list is ignored, tincd still listens."""
    foo = ctx.node(init=INIT)
    foo.cmd("set", "PathOrder", "udp6")
    foo.cmd("add", "ListenAddress", "127.0.0.1")
    foo.start()
    try:
        text = read_log(foo)
        check.is_in(
            "PathOrder ignored: none of the listen addresses is in its families", text
        )
        check.is_in("Listening on 127.0.0.1", text)
        check.is_in(
            "PathOrder ignored: none of the listen addresses is in its families (see the log)",
            info(foo, foo.name),
        )
    finally:
        foo.cmd("stop")


def test_reload(ctx: Test) -> None:
    """A reload that removes the list: no PathOrder again."""
    foo = ctx.node(init=INIT)
    foo.cmd("set", "PathOrder", "udp4")
    foo.start()
    try:
        check.is_in("(PathOrder in tinc.conf or conf.d)", info(foo, foo.name))
        foo.cmd("del", "PathOrder")
        foo.cmd("reload")
        check.is_in(f"Path order:   {DEFAULT_INFO} (default)", info(foo, foo.name))
        check.true(
            dump_line(foo, foo.name).endswith(f" path default:{DEFAULT} using -")
        )
    finally:
        foo.cmd("stop")


def test_names_marker() -> None:
    """tincd --version and tinc --version name the entries; tools look for this line."""
    for binary in (TINCD_PATH, TINC_PATH):
        out = subp.run(
            [binary, "--version"],
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        ).stdout
        check.is_in("\nPathOrder names: udp6 udp4 tcp6 tcp4\n", out)


test_names_marker()

with Test("PathOrder: default") as context:
    test_default(context)

with Test("PathOrder: legacy") as context:
    test_legacy(context)

with Test("PathOrder: node-wide") as context:
    test_node_wide(context)

with Test("PathOrder: bad node-wide lists") as context:
    test_bad_node_wide(context)

with Test("PathOrder: given twice, and in hosts/MYSELF") as context:
    test_twice_and_myself(context)

with Test("PathOrder: the level of a doubled line") as context:
    test_levels(context)

with Test("PathOrder: per-peer lists") as context:
    test_per_peer(context)

with Test("PathOrder: cut by AddressFamily") as context:
    test_cut_by_address_family(context)

with Test("PathOrder: no listen address in its families") as context:
    test_no_listen(context)

with Test("PathOrder: reload") as context:
    test_reload(context)
