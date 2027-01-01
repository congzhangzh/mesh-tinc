#!/usr/bin/env python3
# pylint: disable=line-too-long,too-many-locals,too-many-statements,too-many-instance-attributes,missing-function-docstring

"""Test DataOverTCP: a node's own data to one peer goes over their meta connection, and nothing else changes.

The layout of a mesh with a center: c is the center, h connects to c, a connects to both h and c, d (a home peer)
connects to h. a's hosts/c and c's hosts/a say DataOverTCP = yes. a's UDP for c is pinned at a counting relay:
a burst of data from a to c must not cross it (only the probes do, as in an idle window), and must arrive.
Unlike a per-peer TCPOnly the option is local: it is not a connection option, so no edge carries it. h and d
must see a and c without TCPONLY or INDIRECT, a must still confirm UDP with d, the UDP session between a and
c must stay up (the probes are untouched), and no node may get a probe over TCP (what broke the home links when
a relay forwarded other nodes' probes over TCP).
"""

import array
import os
import socket
import tempfile
import threading
import time

from testlib import check, cmd
from testlib.log import log
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    TIMERS,
    ipv4_packet,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.test import Test

stop_on_sigterm()

OPTION_INDIRECT = 0x1
OPTION_TCPONLY = 0x2
BURST = 200


def options(node, peer: str) -> int:
    """peer's options in node's `dump nodes`, or -1."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        cols = line.split()
        if cols and cols[0] == peer and "options" in cols:
            return int(cols[cols.index("options") + 1], 16)
    return -1


def rx_packets(node, peer: str) -> int:
    """Packets node received from peer (the `rx <packets> <bytes>` of `dump nodes`), or -1."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        cols = line.split()
        if cols and cols[0] == peer and "rx" in cols:
            return int(cols[cols.index("rx") + 1])
    return -1


def test_data_over_tcp(ctx: Test) -> None:
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix_path = tempfile.mkstemp()[1] + ".socket"
    unix.bind(unix_path)
    unix.listen(1)
    mine, his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)

    c = ctx.node(init=TIMERS + "add Subnet 10.99.3.1/32\n")
    c.start()

    h = ctx.node(init=TIMERS + "add Subnet 10.99.2.1/32\n")
    cmd.exchange(h, c)
    h.cmd("add", "ConnectTo", c.name)
    h.add_script(c.script_up)
    h.start()
    wait_script(h, c.script_up)

    d = ctx.node(init=TIMERS + "add Subnet 10.99.4.1/32\n")
    cmd.exchange(d, h)
    cmd.exchange(d, c)
    d.cmd("add", "ConnectTo", h.name)
    d.add_script(c.script_up)
    d.start()
    wait_script(d, c.script_up)

    a = ctx.node(
        init=TIMERS
        + f"set DeviceType fd\nset Device {unix_path}\nadd Subnet 10.99.1.1/32\n"
    )
    for peer in (h, c, d):
        cmd.exchange(a, peer)
    a.cmd("add", "ConnectTo", h.name)
    a.cmd("add", "ConnectTo", c.name)
    a.cmd("set", f"{c}.DataOverTCP", "yes")
    c.cmd("set", f"{a}.DataOverTCP", "yes")
    c.cmd("reload")
    relay = Relay(c.port)
    a.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay.port}")

    def send_fd() -> None:
        conn, _ = unix.accept()
        with conn:
            conn.sendmsg(
                [b" "],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        array.array("i", [his.fileno()]),
                    )
                ],
            )

    threading.Thread(target=send_fd, daemon=True).start()
    for peer in (h, c, d):
        a.add_script(peer.script_up)
    a.start()
    for peer in (h, c, d):
        wait_script(a, peer.script_up)

    try:
        out, _ = a.cmd("dump", "connections")
        check.is_in(c.name, out)  # a's own meta connection to c

        # The a<->c UDP session still comes up: the probes are untouched.
        def c_confirmed() -> bool:
            mine.send(ipv4_packet("10.99.1.1", "10.99.3.1"))
            return bool(node_info(a, c.name)[2] & STATUS_UDP_CONFIRMED)

        wait_for("a confirms UDP with c (probes still UDP)", c_confirmed, 20)

        # a's data to c: a burst crosses the relay no more than an idle window does (the probes), and arrives.
        time.sleep(1)
        idle0 = relay.forwarded
        time.sleep(2)
        idle = relay.forwarded - idle0
        before, burst0 = rx_packets(c, a.name), relay.forwarded
        for _ in range(BURST):
            mine.send(ipv4_packet("10.99.1.1", "10.99.3.1"))
            time.sleep(0.01)
        wait_for(
            "c receives a's burst",
            lambda: rx_packets(c, a.name) >= before + BURST - 5,
            10,
        )
        burst = relay.forwarded - burst0
        log.info(
            "relay a->c: %d datagrams in a 2 s idle window, %d during a %d-packet burst",
            idle,
            burst,
            BURST,
        )
        # tinc probes while it sends data (try_tx), so some datagrams cross during the burst; the data itself
        # would be all BURST of them.
        check.true(burst < BURST // 4)

        # Local only: h and d see a and c as before (no TCPONLY, no INDIRECT in any edge).
        for viewer in (h, d):
            for peer in (a, c):
                got = options(viewer, peer.name)
                check.true(got >= 0)
                check.equals(0, got & (OPTION_TCPONLY | OPTION_INDIRECT))

        # Another pair of a's keeps UDP.
        def d_confirmed() -> bool:
            mine.send(ipv4_packet("10.99.1.1", "10.99.4.1"))
            return bool(node_info(a, d.name)[2] & STATUS_UDP_CONFIRMED)

        wait_for("a confirms UDP with d", d_confirmed, 20)

        for node in (a, c, h, d):
            check.not_in(
                "PROBE packet from",
                "\n".join(l for l in read_log(node).splitlines() if "via TCP" in l),
            )
    finally:
        relay.stop()
        unix.close()
        mine.close()
        his.close()
        os.remove(unix_path)


with Test(
    "DataOverTCP: own data to one peer over TCP, nothing else changes"
) as context:
    test_data_over_tcp(context)
