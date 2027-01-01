#!/usr/bin/env python3
"""Test that two nodes that dial each other at the same moment get one lasting connection.

Both have a ConnectTo for the other. When both dials finish, each end keeps only one of
the two connections, and the other end may be closing just that one. Before this fix both
then dialled again at once, the new dials crossed as well, and so on for every address
they knew. Nothing here is left to chance: each dial goes through a relay that holds it
until the test lets it go, and brings each byte to the other side after a fixed delay.

- Lockstep: both dials start together and take the same time. Each end closes the
  connection it dialled, so both are gone. The node whose name sorts first dials again at
  once, the other one waits for it: one more dial, and the connection stays.
- The next one is nearly ready: the peer closes the connection we dialled because its own
  dial is ready, a moment before that is ready at our end. We must not dial into it.
- The peer does not come back after a crossing: the node that waits for it dials again by
  itself, and the crossing does not count as a failed round.
- A command during that wait: `retry` makes it dial at once, `reload` leaves the wait as
  it is; it dials once either way. If its ConnectTo is gone, it does not dial any more.
"""

import functools
import heapq
import itertools
import re
import select
import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test
from testlib.util import append_line

stop_on_sigterm()

INIT = "set AutoConnect no\nset LogLevel 5\nset PingTimeout 10\n"
DELAY = (
    0.5  # each way; the two dials cross if they start within this time of each other
)
ADDRESSES = 4  # without the fix every address in the list is good for one more crossing
WAIT = 3.5  # the longest wait after a crossing


class Link:
    """One TCP connection through the relay."""

    def __init__(self, near: socket.socket) -> None:
        self.near = near  # the node that dialled
        self.far: T.Optional[socket.socket] = None
        self.closed_by: T.Optional[str] = None


class Relay:
    """Stands between a node that dials and its peer."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.delay = {"near": 0.0, "far": 0.0}  # of what this end sends
        self.go = threading.Event()  # until then a dial is accepted, but goes nowhere
        self.max_links = 1000  # further dials are closed at once
        self.links: T.List[Link] = []
        self.times: T.List[float] = []  # of each dial
        self._later: T.List[T.Tuple[float, int, T.Callable[[], None]]] = []
        self._count = itertools.count()
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the relay and close everything."""
        self._running = False
        self._thread.join()
        self._sock.close()
        for link in self.links:
            self._close(link)

    def is_closed(self) -> bool:
        """Has one end closed the first connection?"""
        return self.links[0].closed_by is not None

    @staticmethod
    def _close(link: Link) -> None:
        link.near.close()
        if link.far:
            link.far.close()

    def _accept(self) -> None:
        near, _ = self._sock.accept()
        self.times.append(time.monotonic())
        link = Link(near)
        self.links.append(link)
        if len(self.links) > self.max_links:
            link.closed_by = "relay"
            near.close()

    def _connect(self) -> None:
        for link in self.links:
            if link.far or link.closed_by:
                continue
            try:
                link.far = socket.create_connection(("127.0.0.1", self.target_port), 5)
            except OSError:
                link.closed_by = "relay"
                link.near.close()

    def _forward(self, link: Link, end: str) -> None:
        source, sink = (link.near, link.far) if end == "near" else (link.far, link.near)
        assert source and sink
        try:
            data = source.recv(65536)
        except OSError:
            data = b""

        def deliver() -> None:
            try:
                if data:
                    sink.sendall(data)
                else:
                    self._close(link)
            except OSError:
                pass

        if not data:
            link.closed_by = link.closed_by or end
        when = time.monotonic() + self.delay[end]
        heapq.heappush(self._later, (when, next(self._count), deliver))

    def _run(self) -> None:
        while self._running:
            while self._later and self._later[0][0] <= time.monotonic():
                heapq.heappop(self._later)[2]()
            if self.go.is_set():
                self._connect()
            ends = {}
            for link in self.links:
                if link.far and not link.closed_by:
                    ends[link.near] = (link, "near")
                    ends[link.far] = (link, "far")
            for sock in select.select([self._sock, *ends], [], [], 0.005)[0]:
                if sock is self._sock:
                    self._accept()
                else:
                    self._forward(*ends[sock])


class Pair(T.NamedTuple):
    """Two nodes that dial each other. first has the name that sorts first."""

    first: Tinc
    second: Tinc
    from_first: Relay
    from_second: Relay

    def stop(self) -> None:
        """Stop the nodes, then the relays."""
        for node in self.first, self.second:
            node.cmd("stop", code=None)
        self.from_first.stop()
        self.from_second.stop()


def pair(ctx: Test) -> Pair:
    """Two nodes, stopped, each with a ConnectTo for the other through a relay."""
    first, second = sorted(
        (ctx.node(init=INIT), ctx.node(init=INIT)), key=lambda node: node.name
    )
    first.start()
    second.start()
    cmd.exchange(first, second)
    # While both nodes run: else a relay could get a node's port, and dial itself without end
    relays = [Relay(second.port), Relay(first.port)]
    for node in first, second:
        node.cmd("stop")
    for node, peer, relay in (
        (first, second, relays[0]),
        (second, first, relays[1]),
    ):
        node.cmd("add", "ConnectTo", peer.name)
        # Only these addresses: neither the remembered ones nor those of the edges, or they
        # would find the way around the relay
        node.cmd("set", f"{peer}.TCPPull", "no")
        node.cmd("del", f"{peer}.Address")
        for _ in range(ADDRESSES):
            append_line(
                node.sub("hosts", peer.name), f"Address = 127.0.0.1 {relay.port}"
            )
    return Pair(first, second, *relays)


def is_up(node: Tinc, peer: Tinc) -> bool:
    """Does node have an active connection with peer?"""
    text = read_log(node)
    up = text.rfind(f"Connection with {peer} (")
    return up > text.rfind(f"Closing connection with {peer} (")


def is_down(node: Tinc, peer: Tinc) -> bool:
    """Has node no active connection with peer?"""
    return not is_up(node, peer)


def start_held(nodes: Pair) -> T.Tuple[int, int]:
    """Start both; each dials, and the relays hold both dials."""
    for node in nodes.first, nodes.second:
        node.cmd("start", "--logfile", node.sub("log"))
    wait_for("the first node's dial", lambda: len(nodes.from_first.links) == 1)
    wait_for("the second node's dial", lambda: len(nodes.from_second.links) == 1)
    return len(read_log(nodes.first)), len(read_log(nodes.second))


def let_both_go(nodes: Pair) -> None:
    """Both dials go on in the same moment and take the same time: both are lost."""
    for relay in nodes.from_first, nodes.from_second:
        relay.delay = {"near": DELAY, "far": DELAY}
    for relay in nodes.from_first, nodes.from_second:
        relay.go.set()
    for relay in nodes.from_first, nodes.from_second:
        # Each end closes the connection that it dialled itself
        wait_for("the crossing", relay.is_closed)
        check.equals("near", relay.links[0].closed_by)
    # The other end hears of it after the delay
    for node, peer in ((nodes.first, nodes.second), (nodes.second, nodes.first)):
        wait_for(f"the loss at {node}", functools.partial(is_down, node, peer))


def test_lockstep(ctx: Test) -> None:
    """Both connections are lost, the first name dials again, and that is all."""
    nodes = pair(ctx)
    start_held(nodes)
    let_both_go(nodes)
    time.sleep(WAIT + 4 * DELAY + 1)
    dials = len(nodes.from_first.links), len(nodes.from_second.links)
    log.info("dials of the first and the second name: %s", dials)
    check.equals((2, 1), dials)
    check.true(is_up(nodes.first, nodes.second))
    check.true(is_up(nodes.second, nodes.first))
    check.is_in(f"Already connected to {nodes.first}", read_log(nodes.second))
    nodes.stop()


def test_nearly_ready(ctx: Test, loser_is_first: bool) -> None:
    """The peer of loser closes loser's connection, as its own dial is ready there."""
    nodes = pair(ctx)
    if loser_is_first:
        loser, peer, from_loser, from_peer = nodes
    else:
        peer, loser, from_peer, from_loser = nodes
    start_held(nodes)
    from_loser.go.set()
    wait_for("loser's connection", lambda: is_up(loser, peer) and is_up(peer, loser))
    # What peer sends last, its ACK, arrives after it closed loser's connection
    from_peer.delay["near"] = DELAY
    from_peer.go.set()
    wait_for("the end of loser's connection", from_loser.is_closed)
    check.equals("far", from_loser.links[0].closed_by)
    time.sleep(WAIT + 1)
    dials = len(from_loser.links), len(from_peer.links)
    log.info("dials of loser and peer: %s", dials)
    check.equals((1, 1), dials)
    check.true(is_up(loser, peer))
    check.true(is_up(peer, loser))
    # loser's ConnectTo lives on in the connection that peer made
    check.is_in(f"Already connected to {peer}", read_log(loser))
    nodes.stop()


def test_peer_dies(ctx: Test) -> None:
    """After a crossing the first name is gone: the second one dials after its wait."""
    nodes = pair(ctx)
    _, skip = start_held(nodes)
    nodes.from_first.max_links = 1
    let_both_go(nodes)
    lost = time.monotonic()
    nodes.first.cmd("stop")
    relay = nodes.from_second
    wait_for("the second node's next dial", lambda: len(relay.links) > 1, WAIT + 5)
    took = relay.times[1] - lost
    log.info("the second node dialled again after %.1f s", took)
    check.greater(WAIT + 1, took)
    # That round fails, and it is the first one that does
    wait_for("the failed round", lambda: "Trying to re-est" in read_log(nodes.second))
    waits = re.findall(r"connection in (\d+) seconds", read_log(nodes.second)[skip:])
    check.equals("5", waits[0])
    nodes.stop()


def test_command(ctx: Test, command: str, longest: float) -> None:
    """During the second name's wait it gets a command: it dials in time, and only once."""
    nodes = pair(ctx)
    start_held(nodes)
    nodes.from_first.max_links = 1
    let_both_go(nodes)
    skip = len(read_log(nodes.second))
    start = time.monotonic()
    nodes.second.cmd(command)
    relay = nodes.from_second
    wait_for("the dial after the command", lambda: len(relay.links) > 1)
    took = relay.times[1] - start
    log.info("%s: dialled after %.1f s", command, took)
    check.greater(longest, took)
    time.sleep(WAIT + 1)
    check.equals(2, len(relay.links))
    check.true(is_up(nodes.second, nodes.first))
    # A second timer would have found the connection
    check.not_in("Already connected", read_log(nodes.second)[skip:])
    nodes.stop()


def test_removed(ctx: Test) -> None:
    """During the second name's wait its ConnectTo is removed: it does not dial."""
    nodes = pair(ctx)
    start_held(nodes)
    nodes.from_first.max_links = 1
    let_both_go(nodes)
    nodes.second.cmd("del", "ConnectTo", nodes.first.name)
    nodes.second.cmd("reload")
    time.sleep(WAIT + 2)
    check.equals(1, len(nodes.from_second.links))
    nodes.second.cmd("pid")
    nodes.stop()


if __name__ == "__main__":  # names_crossing.py uses the relay
    with Test("both dials in lockstep: one more dial") as context:
        test_lockstep(context)

    with Test("the peer's dial is nearly ready, we have the first name") as context:
        test_nearly_ready(context, True)

    with Test("the peer's dial is nearly ready, we have the second name") as context:
        test_nearly_ready(context, False)

    with Test("the peer is gone after a crossing") as context:
        test_peer_dies(context)

    with Test("tinc retry during the wait") as context:
        test_command(context, "retry", 1.5)

    with Test("tinc reload during the wait") as context:
        test_command(context, "reload", WAIT + 1)

    with Test("the ConnectTo is removed during the wait") as context:
        test_removed(context)
