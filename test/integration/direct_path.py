#!/usr/bin/env python3
"""Test DirectPath: the order in which a node tries direct paths to a peer.

Layout: hub h; a and b connect to h only, with TCPHolePunch on. a has an fd device and
sends b's subnet a packet every 0.2 s, so it calls try_tx() for b. Where UDP must fail,
each end pins the other's UDP address at a black hole (a bound socket nobody reads).

- udp,tcp with UDP blocked: after the grace a punch gives a and b a direct connection,
  and a's packets reach b.
- tcp: no UDP between a and b at all (no probes sent, none answered), a direct punched
  connection carries the data; local only: h sees no TCPONLY or INDIRECT for either.
- udp (no DirectPath) with UDP blocked: no punch, the data goes through h as before.
"""

import array
import os
import re
import socket
import tempfile
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import (
    TIMERS,
    ipv4_packet,
    read_log,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

OPTION_INDIRECT = 0x1
OPTION_TCPONLY = 0x2

INIT = (
    TIMERS
    + """
    set AddressFamily ipv4
    set Address 127.0.0.1
    set PingTimeout 3
"""
)


def node_field(node: Tinc, peer: str, field: str) -> int:
    """A numeric field (options in hex, rx in packets) of peer in node's `dump nodes`, or -1."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        cols = line.split()
        if cols and cols[0] == peer and field in cols:
            value = cols[cols.index(field) + 1]
            return int(value, 16) if field == "options" else int(value)
    return -1


def direct(node: Tinc, peer: Tinc) -> bool:
    """node has a meta connection with peer."""
    out, _ = node.cmd("dump", "connections")
    return bool(re.search(rf"^{peer} at ", out, re.M))


class Sender:  # pylint: disable=too-few-public-methods
    """Hands a its fd device, then sends b's subnet a packet every 0.2 s."""

    def __init__(self) -> None:
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.path = tempfile.mkstemp()[1] + ".socket"
        self.unix.bind(self.path)
        self.unix.listen(1)
        self.mine, self.his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.running = True
        threading.Thread(target=self._hand_over, daemon=True).start()

    def _hand_over(self) -> None:
        conn, _ = self.unix.accept()
        with conn:
            conn.sendmsg(
                [b" "],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        array.array("i", [self.his.fileno()]),
                    )
                ],
            )
        while self.running:
            try:
                self.mine.send(ipv4_packet("10.98.1.1", "10.98.2.1"))
            except OSError:
                return
            time.sleep(0.2)

    def stop(self) -> None:
        """Stop sending and close everything."""
        self.running = False
        time.sleep(0.3)
        for sock in (self.unix, self.mine, self.his):
            sock.close()
        os.remove(self.path)


def setup(
    ctx: Test, path: T.Optional[str], block_udp: bool
) -> T.Tuple[Tinc, Tinc, Tinc, Sender, T.List[socket.socket]]:
    """Start h, b and a as described above; DirectPath = path on both ends (None: not set)."""
    sender = Sender()
    h = ctx.node(init=INIT)
    b = ctx.node(
        init=INIT
        + "set TCPHolePunch yes\nset DeviceType dummy\nadd Subnet 10.98.2.1/32\n"
    )
    a = ctx.node(
        init=INIT
        + "set TCPHolePunch yes\nset DeviceType fd\n"
        + f"set Device {sender.path}\nadd Subnet 10.98.1.1/32\n"
    )
    h.start()
    for one, other in ((a, h), (b, h), (a, b)):
        cmd.exchange(one, other)
    # a and b never dial each other: only a punch can connect them directly
    a.cmd("del", f"{b}.Address")
    b.cmd("del", f"{a}.Address")
    a.cmd("add", "ConnectTo", h.name)
    b.cmd("add", "ConnectTo", h.name)

    holes = []
    if block_udp:
        for one, other in ((a, b), (b, a)):
            hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            hole.bind(("127.0.0.1", 0))
            holes.append(hole)
            one.cmd("set", f"{other}.UDPAddress", f"127.0.0.1 {hole.getsockname()[1]}")
    if path:
        a.cmd("set", f"{b}.DirectPath", path)
        b.cmd("set", f"{a}.DirectPath", path)

    for one in (a, b):
        one.add_script(h.script_up)
    b.start()
    wait_script(b, h.script_up)
    a.start()
    wait_script(a, h.script_up)
    return h, a, b, sender, holes


def arrives(a: Tinc, b: Tinc, timeout: float = 20) -> None:
    """a's packets keep reaching b."""
    before = node_field(b, a.name, "rx")
    wait_for(
        "b receives a's packets",
        lambda: node_field(b, a.name, "rx") >= before + 10,
        timeout,
    )


def cleanup(sender: Sender, holes: T.List[socket.socket]) -> None:
    """Stop the sender and close the black holes."""
    sender.stop()
    for hole in holes:
        hole.close()


def test_udp_tcp(ctx: Test) -> None:
    """udp,tcp with UDP blocked: a punch after the grace, and the data arrives."""
    h, a, b, sender, holes = setup(ctx, "udp,tcp", block_udp=True)
    try:
        wait_for(
            "a direct connection after the UDP grace",
            lambda: direct(a, b) and direct(b, a),
            45,
        )
        check.is_in(
            f"TCP hole punch: DirectPath = udp,tcp for {b}, no direct connection and no UDP",
            read_log(a),
        )
        arrives(a, b)
        check.true(direct(h, a) and direct(h, b))
    finally:
        cleanup(sender, holes)


def test_tcp(ctx: Test) -> None:
    """tcp: no UDP between a and b, a punched connection carries the data, local only."""
    h, a, b, sender, holes = setup(ctx, "tcp", block_udp=False)
    try:
        wait_for(
            "a direct connection at once", lambda: direct(a, b) and direct(b, a), 30
        )
        arrives(a, b)
        time.sleep(2)
        a_log, b_log = read_log(a), read_log(b)
        check.is_in(
            f"TCP hole punch: DirectPath = tcp for {b}, no direct connection", a_log
        )
        for other, text in ((b, a_log), (a, b_log)):
            lines = text.splitlines()
            sent = "\n".join(line for line in lines if f" to {other} " in line)
            got = "\n".join(line for line in lines if f" from {other} " in line)
            check.not_in("Sending UDP probe length", sent)
            check.not_in("Got UDP probe request", got)
        for peer in (a, b):
            opts = node_field(h, peer.name, "options")
            check.true(opts >= 0)
            check.equals(0, opts & (OPTION_TCPONLY | OPTION_INDIRECT))
    finally:
        cleanup(sender, holes)


def test_udp_default(ctx: Test) -> None:
    """No DirectPath, UDP blocked: no punch, the data goes through h."""
    h, a, b, sender, holes = setup(ctx, None, block_udp=True)
    try:
        arrives(a, b)
        time.sleep(15)
        check.false(direct(a, b))
        check.not_in("DirectPath", read_log(a))
        check.true(direct(h, a))
    finally:
        cleanup(sender, holes)


with Test("DirectPath = udp,tcp punches when UDP fails") as context:
    test_udp_tcp(context)

with Test(
    "DirectPath = tcp: no UDP, data over a punched connection, local only"
) as context:
    test_tcp(context)

with Test("no DirectPath: no punch, as before") as context:
    test_udp_default(context)
