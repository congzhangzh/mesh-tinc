#!/usr/bin/env python3
"""Test that two nodes get a data key at once when both ask for it at the same moment.

Each of them starts a key exchange with a REQ_KEY when it has the first packet for the
other one. If both do so within one trip time of the meta connection, the two requests
cross. Both must then go on with the same one: if each drops its own exchange for the
other's, there is no key, and both try again 10 s later, in the same second.
"""

import threading
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, drain, field
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.proc import Tinc
from testlib.slow_tcp import SlowTcp
from testlib.test import Test

stop_on_sigterm()

STATUS_VALIDKEY = 0x02
STATUS_REACHABLE = 0x10

# Requests sent within this time cross for certain
DELAY = 0.5

# A key exchange is three messages one after the other. A new try only comes after 10 s.
KEY_TIME = 6

TURNS = 5

REQUEST = "Sending REQ_KEY to"
CROSSED = "while we already started a SPTPS session"


def has(node: Tinc, peer: Tinc, flag: int) -> bool:
    """node's status of peer has flag set."""
    return bool(max(0, field(node, peer.name, "status")) & flag)


def init(ctx: Test, name: str) -> T.Tuple[Tinc, Sender]:
    """A node with a (paused) sender behind its fd device."""
    number = 1 if name == "a" else 2
    sender = Sender(f"10.98.{number}.1", f"10.98.{3 - number}.1")
    sender.paused = True
    threading.Thread(target=drain, args=(sender,), daemon=True).start()
    node = ctx.node(init=f"""
        set AutoConnect no
        set LogLevel 5
        set DeviceType fd
        set Device {sender.path}
        add Subnet 10.98.{number}.1/32
        """)
    return node, sender


def start_sending(a: Tinc, b: Tinc, senders: T.Iterable[Sender]) -> None:
    """Data both ways from the same moment on, and a key at both ends soon after."""
    for node, peer in ((a, b), (b, a)):
        wait_for(f"{node} reaches {peer}", lambda n=node, p=peer: has(n, p, STATUS_REACHABLE))  # type: ignore
        check.false(has(node, peer, STATUS_VALIDKEY))
    for sender in senders:
        sender.paused = False
    wait_for(
        "a data key at both ends",
        lambda: has(a, b, STATUS_VALIDKEY) and has(b, a, STATUS_VALIDKEY),
        KEY_TIME,
    )


def stop(senders: T.Iterable[Sender], *relays: SlowTcp) -> None:
    """Stop the senders and the relays."""
    for sender in senders:
        sender.stop()
    for relay in relays:
        relay.stop()


def test_direct(swap: bool) -> None:
    """The two requests must cross. On a busy machine one of them can come too late for that."""
    title = "both ask for a key at once" + (", the other one connects" if swap else "")
    for turn in range(TURNS):
        with Test(title) as ctx:
            if crossed(ctx, swap):
                return
        log.info("they did not cross in try %d", turn + 1)
    raise RuntimeError(f"the requests did not cross in {TURNS} tries")


def crossed(ctx: Test, swap: bool) -> bool:
    """Two nodes with a slow meta connection; swap: the other one connects. A key must be there
    soon in any case; False if the requests did not cross, so that this has tested nothing.
    """
    (a, to_b), (b, to_a) = init(ctx, "a"), init(ctx, "b")
    if swap == (a.name < b.name):
        a, b = b, a
    cmd.exchange(a, b)
    b.start()
    tcp = SlowTcp(("127.0.0.1", b.port), DELAY)
    try:
        a.cmd("set", f"{b}.Address", f"127.0.0.1 {tcp.port}")
        a.cmd("add", "ConnectTo", b.name)
        a.add_script(b.script_up)
        a.start()
        wait_script(a, b.script_up)
        start_sending(a, b, (to_b, to_a))

        logs = [read_log(node) for node in (a, b)]
        log.info("REQ_KEYs sent: %s", [text.count(REQUEST) for text in logs])
        return all(REQUEST in text for text in logs) and any(
            CROSSED in text for text in logs
        )
    finally:
        stop((to_a, to_b), tcp)


def test_no_public_key(ctx: Test) -> None:
    """a and b only know each other through c, and b does not have a's public key yet: it drops
    a's request and asks for that key. After that a must take b's request, not wait for its own.
    """
    (a, to_b), (b, to_a) = init(ctx, "a"), init(ctx, "b")
    if a.name > b.name:
        a, b = b, a
    c = ctx.node(init="set AutoConnect no\nset DeviceType dummy")
    relays = []
    try:
        for node in (a, b):
            cmd.exchange(node, c)
        a.cmd("import", stdin=b.cmd("export")[0])
        c.start()
        for node in (a, b):
            relays.append(SlowTcp(("127.0.0.1", c.port), DELAY / 2))
            node.cmd("set", f"{c}.Address", f"127.0.0.1 {relays[-1].port}")
            node.cmd("add", "ConnectTo", c.name)
            node.start()
        start_sending(a, b, (to_b, to_a))
        check.is_in(f"Learned Ed25519 public key from {a}", read_log(b))
        check.is_in(REQUEST, read_log(a))
    finally:
        stop((to_a, to_b), *relays)


test_direct(False)
test_direct(True)

with Test("both ask for a key at once, one has no public key of the other") as context:
    test_no_public_key(context)
