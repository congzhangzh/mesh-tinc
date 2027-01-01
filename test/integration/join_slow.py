#!/usr/bin/env python3
"""Test `tinc join` with an inviter that is slow to answer, or dead.

- The inviter's invitation-accepted script takes 8 s: the join succeeds without waiting for
  it (tincd waits for the script, and afterwards drops a join that took over PingTimeout).
- The inviter's last answer is 7 s late: the join succeeds.
- The inviter never says a word, or falls silent after it sent the configuration: the join
  ends with an error, sooner in the first case, where the invitation is still good.
"""

import socket
import threading
import time
import typing as T

from testlib import check
from testlib.log import log
from testlib.pin import stop_on_sigterm
from testlib.proc import Script, Tinc
from testlib.test import Test

stop_on_sigterm()

SCRIPT_TIME = 8
LATE = 7

# What the joining side sends between its ID line and its new key: the KEX and SIG records
# in the clear (3 bytes of header each), then the cookie in an encrypted record (19 more)
BEFORE_KEY = (68 + 3) + (64 + 3) + (18 + 19)


class LateAnswer:  # pylint: disable=too-few-public-methods
    """A TCP relay to an inviter for one join. From the moment the joining side has sent its
    key, the inviter's answers are held back for delay seconds (None: forever)."""

    def __init__(self, port: int, delay: T.Optional[float]) -> None:
        self.target = port
        self.delay = delay
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.key_sent = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        client, _ = self.listener.accept()
        server = socket.create_connection(("127.0.0.1", self.target))
        threading.Thread(
            target=self._answers, args=(server, client), daemon=True
        ).start()
        sent = b""
        for data in iter(lambda: client.recv(4096), b""):
            sent += data
            _, newline, rest = sent.partition(b"\n")
            if newline and len(rest) > BEFORE_KEY:
                self.key_sent.set()
            server.sendall(data)

    def _answers(self, server: socket.socket, client: socket.socket) -> None:
        for data in iter(lambda: server.recv(4096), b""):
            if self.key_sent.is_set():
                if self.delay is None:
                    log.info("holding %d bytes back for good", len(data))
                    threading.Event().wait()
                time.sleep(self.delay or 0)
            client.sendall(data)


def start_inviter(ctx: Test, script: str = "") -> Tinc:
    """A running node whose invitation-accepted script runs script."""
    foo = ctx.node(init="set AutoConnect no")
    foo.add_script(Script.INVITATION_ACCEPTED, script)
    foo.start()
    return foo


def invite(foo: Tinc, bar: Tinc, port: int) -> str:
    """Invite bar to foo, at 127.0.0.1:port."""
    url, _ = foo.cmd("invite", bar.name)
    return f"127.0.0.1:{port}/{url.strip().rsplit('/', 1)[1]}"


def join(bar: Tinc, url: str, code: int) -> T.Tuple[float, str]:
    """Join, expecting code. Returns how long it took, and stderr."""
    start = time.monotonic()
    _, err = bar.cmd("join", url, code=code)
    took = time.monotonic() - start
    log.info("join took %.1f s, code %d", took, code)
    return took, err


def test_slow_script(ctx: Test) -> None:
    """The inviter's script is slower than both sides' timeouts."""
    foo = start_inviter(ctx, f"    import time\n    time.sleep({SCRIPT_TIME})")
    bar = ctx.node()
    took, err = join(bar, invite(foo, bar, foo.port), 0)
    check.is_in("Invitation successfully accepted", err)
    check.not_in("Timed out waiting", err)
    assert took < SCRIPT_TIME - 1, "the join waited for the script"
    assert foo[Script.INVITATION_ACCEPTED].wait(30), "the script did not finish"
    check.file_exists(foo.sub(f"hosts/{bar}"))


def test_late_answer(ctx: Test) -> None:
    """The invitation is used up, the last answer is late."""
    foo, bar = start_inviter(ctx), ctx.node()
    relay = LateAnswer(foo.port, LATE)
    took, err = join(bar, invite(foo, bar, relay.port), 0)
    check.is_in("Invitation successfully accepted", err)
    assert took >= LATE


def test_dead(ctx: Test) -> None:
    """Both kinds of silence end in an error."""
    foo, bar, baz = start_inviter(ctx), ctx.node(), ctx.node()

    with socket.create_server(("127.0.0.1", 0)) as silent:
        took, err = join(bar, invite(foo, bar, silent.getsockname()[1]), 1)
        check.is_in("Timed out waiting for the server to reply", err)
        assert took < 10

    relay = LateAnswer(foo.port, None)
    took, err = join(baz, invite(foo, baz, relay.port), 1)
    check.is_in("Timed out waiting for the server to reply", err)
    check.is_in("Invitation cancelled", err)
    assert 25 < took < 40


with Test("join while the inviter's script runs") as context:
    test_slow_script(context)

with Test("join with a late answer") as context:
    test_late_answer(context)

with Test("join with a dead inviter") as context:
    test_dead(context)
