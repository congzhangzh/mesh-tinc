#!/usr/bin/env python3

"""Test that a reload does not close an incoming connection that is still in its handshake."""

import socket
import time

from testlib import check
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test


def still_open(sock: socket.socket, wait: float) -> bool:
    """True if the peer has not closed the socket within wait seconds."""
    sock.settimeout(wait)
    try:
        return sock.recv(1) != b""
    except socket.timeout:
        return True
    except ConnectionError:
        return False


def test_reload_keeps_handshake(foo: Tinc) -> None:
    """Connect without sending an ID, reload, and check the connection survives."""
    # start() waits for tinc-up, then reads the port; on Windows the pid file comes later
    foo.add_script(Script.TINC_UP)
    foo.start()
    with socket.create_connection(("127.0.0.1", foo.port), timeout=5) as sock:
        for _ in range(50):  # until tincd has accepted it as "<unknown>"
            out, _ = foo.cmd("dump", "connections")
            if "<unknown> " in out:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("tincd did not accept the connection")
        log.info("reload while a connection has not sent its ID yet")
        foo.cmd("reload")
        check.true(still_open(sock, 1.0))
    foo.cmd("stop")


with Test("reload keeps a connection in its handshake") as context:
    node = context.node(init="set DeviceType dummy\nset Port 0\nset PingTimeout 10")
    test_reload_keeps_handshake(node)
