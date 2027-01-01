#!/usr/bin/env python3
# pylint: disable=line-too-long,too-many-locals,too-many-statements,too-many-instance-attributes,missing-function-docstring

"""Test UDPKeepalive: probe a node's UDP path while the pair is idle.

a and c both connect to a hub h only, so a and c have no meta connection with each
other: tinc probes such a pair only while it sends data (a meta-connected pair is
probed by the ping timer anyway, net.c timeout_handler, which is why the pair here
must not be one). a pins its UDP for c at a relay that counts the datagrams it
passes, sends c packets until UDP is confirmed, then goes idle. Without
UDPKeepalive nothing crosses the relay any more (a NAT in its place would forget the
mapping); with UDPKeepalive set in a's hosts/c, a keeps probing c and c answers.
"""

import array
import os
import socket
import tempfile
import threading
import time
import typing as T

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

IDLE = 11  # seconds of idle window (the whole file must stay under meson's 60 s); the periodic handler runs every 5 s


class Trio:
    """h is the hub; c listens behind it; a has an fd device, so the test can send c packets."""

    def __init__(self, ctx: Test, keepalive: str, a_extra: str = "") -> None:
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix_path = tempfile.mkstemp()[1] + ".socket"
        self.unix.bind(self.unix_path)
        self.unix.listen(1)
        self.mine, self.his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)

        self.h = ctx.node(init=TIMERS)
        self.h.start()
        self.c = ctx.node(init=TIMERS + "add Subnet 10.99.3.1/32\n")
        cmd.exchange(self.c, self.h)
        self.c.cmd("add", "ConnectTo", self.h.name)
        self.c.add_script(self.h.script_up)
        self.c.start()
        wait_script(self.c, self.h.script_up)

        self.a = ctx.node(
            init=TIMERS
            + f"set DeviceType fd\nset Device {self.unix_path}\nadd Subnet 10.99.1.1/32\n"
            + a_extra
        )
        cmd.exchange(self.a, self.h)
        cmd.exchange(
            self.a, self.c
        )  # host files only: AutoConnect is off, a never dials c
        self.a.cmd("add", "ConnectTo", self.h.name)
        self.relay = Relay(self.c.port)
        self.a.cmd("set", f"{self.c}.UDPAddress", f"127.0.0.1 {self.relay.port}")
        if keepalive:
            self.a.cmd("set", f"{self.c}.UDPKeepalive", keepalive)
        self.a.add_script(self.c.script_up)
        threading.Thread(target=self._send_fd, daemon=True).start()
        self.a.start()
        wait_script(self.a, self.c.script_up)

    def _send_fd(self) -> None:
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

    def confirm_udp(self) -> None:
        """a sends c packets (data makes tinc probe) until a has confirmed UDP with c through the relay."""

        def confirmed() -> bool:
            self.mine.send(ipv4_packet("10.99.1.1", "10.99.3.1"))
            return bool(node_info(self.a, self.c.name)[2] & STATUS_UDP_CONFIRMED)

        wait_for("a confirms UDP with c", confirmed, 30)
        check.equals("", self.meta_link())

    def meta_link(self) -> str:
        """a's meta connections other than the hub's (must stay empty)."""
        out, _ = self.a.cmd("dump", "connections")
        names = [line.split()[0] for line in out.splitlines() if line.strip()]
        return " ".join(n for n in names if n not in (self.h.name, "<control>"))

    def idle_counts(self, idle: int = IDLE) -> T.Tuple[int, int]:
        """Let the last packets' probes end, then count what crosses the relay in an idle window."""
        time.sleep(2)
        out0, back0 = self.relay.forwarded, self.relay.returned
        time.sleep(idle)
        out, back = self.relay.forwarded - out0, self.relay.returned - back0
        log.info("idle %d s: %d datagrams a->c, %d c->a", idle, out, back)
        return out, back

    def close(self) -> None:
        self.relay.stop()
        self.unix.close()
        self.mine.close()
        self.his.close()
        os.remove(self.unix_path)


def test_off(ctx: Test) -> None:
    """Without UDPKeepalive an idle pair with no meta connection sends no UDP: the gap a NAT closes."""
    trio = Trio(ctx, "")
    try:
        trio.confirm_udp()
        out, back = trio.idle_counts(8)
        check.equals(0, out)
        check.equals(0, back)
    finally:
        trio.close()


def test_on(ctx: Test) -> None:
    """UDPKeepalive = 2: a probes c while idle, c answers, UDP stays confirmed.

    The probes come from the periodic handler (every 5 s), so UDP stays confirmed only if
    UDPDiscoveryTimeout is longer than that: TIMERS' 3 s is raised to 12 s for a here.
    """
    trio = Trio(ctx, "2", "set UDPDiscoveryTimeout 12\n")
    try:
        trio.confirm_udp()
        out, back = trio.idle_counts()
        check.true(
            out >= 2
        )  # one probe per periodic run (every 5 s): at least 2 in 11 s
        check.true(back >= 1)
        check.true(node_info(trio.a, trio.c.name)[2] & STATUS_UDP_CONFIRMED)
        check.is_in(f"UDPKeepalive: probing {trio.c}", read_log(trio.a))
    finally:
        trio.close()


def test_negative(ctx: Test) -> None:
    """A negative UDPKeepalive is refused with an error and means off."""
    trio = Trio(ctx, "-3")
    try:
        check.is_in(f"UDPKeepalive of {trio.c} must be 0 (off)", read_log(trio.a))
        check.not_in(f"UDPKeepalive: probing {trio.c}", read_log(trio.a))
    finally:
        trio.close()


with Test("UDPKeepalive off: an idle pair sends no UDP") as context:
    test_off(context)

with Test("UDPKeepalive on: an idle pair keeps probing") as context:
    test_on(context)

with Test("UDPKeepalive negative: refused, off") as context:
    test_negative(context)
