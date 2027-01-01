#!/usr/bin/env python3
"""Test tincd with a name server that does not answer at all.

A lookup then takes 10 seconds (glibc) or 5 (musl), and fails. This used to stop the main
loop of tincd in every round of dials: a PING of a healthy peer stayed without an answer,
and that peer closed the connection.

- A dead node whose name is never answered: the connection of the two others stays.
- Two names, the dead one first, the second only in the hosts file: one thread looks them
  up one after the other, so the second name has to wait, but only until its first answer.
  After that it is dialled from memory.
- Several dead names, asked again in every round, and a known name whose address changes:
  the new address is learned, although there is always a dead name to ask.
"""

import time
import typing as T

from testlib import check, cmd, dns
from testlib.dns import set_addresses, start, up, when
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()
dns.own_names(hosts="127.0.0.2 inhosts.test")
server = dns.Dns()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set PingInterval 5
    set PingTimeout 3
"""
FAILED = "Could not set up a meta connection to"
ERROR = "Error looking up"


def add_peer(ctx: Test, node: Tinc, address: str, alive: bool = True) -> Tinc:
    """Another node, which node dials at this address."""
    peer = ctx.node(init=INIT)
    peer.start()
    cmd.exchange(node, peer)
    node.cmd("add", "ConnectTo", peer.name)
    node.cmd("set", f"{peer}.TCPPull", "no")
    set_addresses(node, peer, f"{address} {peer.port}")
    if not alive:
        peer.cmd("stop")
    return peer


def check_stayed(node: Tinc, peer: Tinc) -> None:
    """The two still have the connection they had, and never lost each other.

    "Closing connection with" alone does not show it. A retry dials beside the connection, and
    closes that dial when the PONG shows that the first one is alive.
    """
    for one, other in (node, peer), (peer, node):
        text = read_log(one)
        check.is_in(f"Node {other} (", text)
        check.not_in(f"The meta connection with {other} moves", text)
        check.false(
            any(
                f"Node {other} (" in line and "became unreachable" in line
                for line in text.splitlines()
            )
        )


def test_link_stays(ctx: Test) -> None:
    """90 seconds with a dead node, whose name is asked in every round."""
    server.silent = set()
    server.names = {"dead.test": ["127.0.0.1"]}
    node = ctx.node(init=INIT + "set MaxTimeout 5")
    peer = add_peer(ctx, node, "127.0.0.1")
    dead = add_peer(ctx, node, "dead.test", alive=False)
    start(node)
    up(node, peer)
    server.silent = {"dead.test"}
    pulse = dns.Pulse(node)
    time.sleep(90)
    check.greater(dns.STANDSTILL, pulse.stop())
    check_stayed(node, peer)
    check.greater(read_log(node).count(f"{FAILED} {dead}"), 5)
    check.greater(read_log(node).count(f"{ERROR} dead.test"), 2)


def test_two_names(ctx: Test, punch: str) -> None:
    """The dead name is asked first, the other one is in the hosts file."""
    server.silent = {"dead.test"}
    node = ctx.node(init=INIT + f"set TCPHolePunch {punch}")
    add_peer(ctx, node, "dead.test", alive=False)
    hub = add_peer(ctx, node, "inhosts.test")
    third = add_peer(ctx, node, "127.0.0.1")
    begin = start(node)
    up(node, third)
    pulse = dns.Pulse(node)
    ended = when(node, f"{ERROR} dead.test")
    took = up(node, hub) - ended
    log.info(
        "the dead question took %.1f s, hub was up %.2f s later", ended - begin, took
    )
    # At once, or 5 s later if the next round must do it. With TCPHolePunch it does dial it:
    # after 15 s at most, and a second of jitter
    check.greater(4 if punch == "no" else 17, took)

    skip = len(read_log(node))
    hub.cmd("stop")
    when(node, f"{FAILED} {hub}", skip=skip)
    skip = len(read_log(node))
    hub.cmd("start")
    # Let the dead name be the one that is asked
    node.cmd("retry")
    again = time.monotonic()
    log.info("back from memory %.2f s after a retry", up(node, hub, 3, skip) - again)
    check.greater(dns.STANDSTILL, pulse.stop())
    check_stayed(node, third)


def test_address_changes(ctx: Test) -> None:
    """There is always a dead name in the queue; the known name has a new address."""
    dead = [f"dead{i}.test" for i in range(5)]
    server.silent = set(dead)
    server.names = {"hub.test": ["127.0.0.2"]}
    node = ctx.node(init=INIT + "set MaxTimeout 5")
    hub = add_peer(ctx, node, "hub.test")
    for name in dead:
        add_peer(ctx, node, name, alive=False)
    third = add_peer(ctx, node, "127.0.0.1")
    hub.cmd("set", "ListenAddress", f"127.0.0.2 {hub.port}")
    hub.cmd("stop")
    hub.cmd("start")
    start(node)
    up(node, hub)
    pulse = dns.Pulse(node)
    when(node, f"{ERROR} {dead[0]}")

    hub.cmd("stop")
    hub.cmd("set", "ListenAddress", f"127.0.0.3 {hub.port}")
    server.names = {"hub.test": ["127.0.0.3"]}
    skip = len(read_log(node))
    hub.cmd("start")
    begin = time.monotonic()
    took = up(node, hub, 90, skip) - begin
    log.info("the new address was learned and dialled after %.1f s", took)
    check.is_in(f"Trying to connect to {hub} (127.0.0.3 port", read_log(node)[skip:])
    # 30 s in the queue, and the question that the helper was busy with
    check.greater(50, took)
    check.greater(dns.STANDSTILL, pulse.stop())
    check_stayed(node, third)


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "a healthy connection stays": test_link_stays,
    "two names, TCPHolePunch = no": lambda ctx: test_two_names(ctx, "no"),
    "two names, TCPHolePunch = yes": lambda ctx: test_two_names(ctx, "yes"),
    "the address behind a name changes": test_address_changes,
}

run_cases(CASES)
