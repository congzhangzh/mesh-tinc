#!/usr/bin/env python3

"""Test that UDPPull = no ignores the reflexive UDP address a relay adds to ANS_KEY.

x and c only have meta connections to a. When x exchanges keys with c,
a relays c's ANS_KEY to x and appends the address it sees c at.
"""

import array
import os
import socket
import tempfile
import threading
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import (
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


def run(ctx: Test, pull: bool, expect: T.List[str]) -> str:
    """Let x exchange keys with c through a; return x's log."""
    c = ctx.node(init=TIMERS + "add Subnet 10.99.3.1/32\n")
    c.start()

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
        a.add_script(c.script_up)
        a.cmd("add", "ConnectTo", c.name)
        a.cmd("retry")
        wait_script(a, c.script_up)

        x = ctx.node(
            init=TIMERS
            + f"set DeviceType fd\nset Device {unix_path}\nadd Subnet 10.99.1.1/32\n"
        )
        cmd.exchange(x, a)
        x.cmd("add", "ConnectTo", a.name)
        if not pull:
            # x has no hosts/c: the default from tinc.conf applies to it
            x.cmd("set", "UDPPull", "no")
        x.add_script(a.script_up)
        x.add_script(c.script_up)
        threading.Thread(target=send_fd, daemon=True).start()
        x.start()
        wait_script(x, a.script_up)
        wait_script(x, c.script_up)

        wait_for(
            "UDP between a and x",
            lambda: bool(node_info(a, x.name)[2] & STATUS_UDP_CONFIRMED),
        )
        wait_for(
            "UDP between a and c",
            lambda: bool(node_info(a, c.name)[2] & STATUS_UDP_CONFIRMED),
        )

        log.info("x sends a packet to c, so x and c exchange keys through a")

        def x_has_key() -> bool:
            mine.send(ipv4_packet("10.99.1.1", "10.99.3.1"))
            return f"SPTPS key exchange with {c} " in read_log(x)

        wait_for("key exchange between x and c", x_has_key, 30)
        # wait for the lines themselves: a fixed sleep was too short under ThreadSanitizer
        needles = [line.format(c=c) for line in expect]
        wait_for(
            f"x logs {expect}",
            lambda: all(needle in read_log(x) for needle in needles),
            30,
        )
        return read_log(x).replace(c.name, "C")
    finally:
        unix.close()
        mine.close()
        his.close()
        os.remove(unix_path)


def test_reflexive(ctx_on: Test, ctx_off: Test) -> None:
    """Control first: the reflexive address is used; then UDPPull = no ignores it."""
    on = run(ctx_on, True, ["Using reflexive UDP address from {c}"])
    check.is_in("Using reflexive UDP address from C", on)

    off = run(
        ctx_off,
        False,
        [
            "of {c} from a reflexive address (UDPPull = no)",
            "of {c} from an edge (UDPPull = no)",
        ],
    )
    check.not_in("Using reflexive UDP address from C", off)
    check.is_in("of C from a reflexive address (UDPPull = no)", off)
    check.is_in("of C from an edge (UDPPull = no)", off)


with Test("reflexive control") as on_ctx, Test("UDPPull = no in tinc.conf") as off_ctx:
    test_reflexive(on_ctx, off_ctx)
