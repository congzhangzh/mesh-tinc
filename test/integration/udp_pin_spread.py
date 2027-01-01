#!/usr/bin/env python3

"""Test that UDPAddress is not passed on to other nodes, and its configuration errors."""

import array
import os
import re
import socket
import tempfile
import threading
import time

from testlib import check, cmd
from testlib.log import log
from testlib.pin import (
    Relay,
    STATUS_UDP_CONFIRMED,
    STATUS_UDP_PINNED,
    TIMERS,
    at,
    init,
    ipv4_packet,
    node_info,
    read_log,
    stop_on_sigterm,
    wait_for,
    wait_script,
)
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()


def check_pin_indirect(x: Tinc, c: Tinc, relay: Relay) -> None:
    """T7b: x pins c, which it reaches only through a, then unpins it."""
    # x has no meta connection with c, so changing hosts/c doesn't reconnect anything:
    # the pin must be applied, and removed, on the reachable node at once.
    x.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay.port}")
    wait_for(
        "x pins c",
        lambda: at(x, c, "127.0.0.1", relay.port, STATUS_UDP_PINNED),
    )
    x.cmd("del", f"{c}.UDPAddress")
    wait_for(
        "x unpins c",
        lambda: not node_info(x, c.name)[2] & STATUS_UDP_PINNED
        and node_info(x, c.name)[1] not in (relay.port, -1),
    )
    check.in_file(x.sub("log"), f"UDP address of {c} is no longer pinned")


def test_no_spread(ctx: Test) -> None:
    """T7: a does not hand its pin of c to x, when it relays x's key exchange with c."""
    c = ctx.node(init=TIMERS + "add Subnet 10.99.3.1/32\n")
    c.start()

    relay = Relay(c.port)
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix_path = tempfile.mkstemp()[1] + ".socket"
    unix.bind(unix_path)
    unix.listen(1)
    mine, his = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)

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

    try:
        a = ctx.node(init=TIMERS)
        a.start()
        cmd.exchange(a, c)
        # set and add reload the running tincd, which may connect at once
        a.add_script(c.script_up)
        a.cmd("set", f"{c}.UDPAddress", f"127.0.0.1 {relay.port}")
        a.cmd("add", "ConnectTo", c.name)
        a.cmd("retry")
        wait_script(a, c.script_up)

        x = ctx.node(
            init=TIMERS
            + f"set DeviceType fd\nset Device {unix_path}\nadd Subnet 10.99.1.1/32\n"
        )
        cmd.exchange(x, a)
        x.cmd("add", "ConnectTo", a.name)
        x.add_script(a.script_up)
        x.add_script(c.script_up)
        threading.Thread(target=send_fd, daemon=True).start()
        x.start()
        wait_script(x, a.script_up)
        wait_script(x, c.script_up)

        wait_for(
            "a pins c",
            lambda: at(
                a, c, "127.0.0.1", relay.port, STATUS_UDP_CONFIRMED | STATUS_UDP_PINNED
            ),
        )
        wait_for(
            "UDP between a and x",
            lambda: bool(node_info(a, x.name)[2] & STATUS_UDP_CONFIRMED),
        )

        log.info("x sends a packet to c, so x and c exchange keys through a")

        def x_has_key() -> bool:
            mine.send(ipv4_packet("10.99.1.1", "10.99.3.1"))
            return f"SPTPS key exchange with {c} " in read_log(x)

        wait_for("key exchange between x and c", x_has_key, 30)
        time.sleep(2)

        x_log = read_log(x)
        check.not_in(
            f"port {relay.port}",
            "\n".join(
                re.findall(
                    rf"(?:reflexive UDP address from {c}|UDP address of {c} set to).*",
                    x_log,
                )
            ),
        )
        info = node_info(x, c.name)
        check.true(info[1] != relay.port)
        log.info("x sees c at %s", info)

        check_pin_indirect(x, c, relay)
    finally:
        relay.stop()
        unix.close()
        mine.close()
        his.close()
        os.remove(unix_path)


def test_errors(ctx: Test) -> None:
    """T9, T10: bad names, a pin on ourself, and a pin on another node's address."""
    a, c, _ = init(ctx, "no-such-host.invalid 655")
    check.in_file(a.sub("log"), "Could not resolve UDPAddress no-such-host.invalid of")
    check.false(node_info(a, c.name)[2] & STATUS_UDP_PINNED)

    log.info("T10: pinning c on a third node's own address is warned about")
    b = ctx.node(init=TIMERS)
    b.start()
    cmd.exchange(a, b)
    a.add_script(b.script_up)
    a.cmd("add", "ConnectTo", b.name)
    a.cmd("retry")
    wait_script(a, b.script_up)
    wait_for(
        "UDP to b",
        lambda: bool(node_info(a, b.name)[2] & STATUS_UDP_CONFIRMED),
    )
    host, port, _ = node_info(a, b.name)
    a.cmd("set", f"{c}.UDPAddress", f"{host} {port}")
    wait_for(
        "collision warning",
        lambda: f"UDP address {host} port {port} of {c} is also the UDP address of {b}"
        in read_log(a),
    )

    log.info("T9: UDPAddress of myself is ignored")
    a.cmd("set", f"{a}.UDPAddress", "127.0.0.1 1")
    wait_for(
        "warning about myself",
        lambda: "Ignoring UDPAddress in the host configuration of myself"
        in read_log(a),
    )


with Test("the pin does not spread") as context:
    test_no_spread(context)

with Test("configuration errors") as context:
    test_errors(context)
