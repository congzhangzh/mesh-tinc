#!/usr/bin/env python3

"""Check SPTPS cipher suite negotiation driven by CipherSuites and PreferredCipherSuite."""

import time
import typing as T

from testlib.test import Test
from testlib.proc import Tinc
from testlib.log import log
from testlib.feature import Feature
from testlib import cmd, check

CHACHA = "chacha20-poly1305"
GCM = "aes-256-gcm"

# (foo settings, bar settings, expected suite or None when they must not connect)
Settings = T.Dict[str, str]
CASES: T.List[T.Tuple[Settings, Settings, T.Optional[str]]] = [
    ({}, {}, CHACHA),
    ({"PreferredCipherSuite": GCM}, {"PreferredCipherSuite": GCM}, GCM),
    ({"PreferredCipherSuite": GCM}, {}, CHACHA),
    ({"CipherSuites": GCM}, {}, GCM),
    ({"CipherSuites": "all", "PreferredCipherSuite": GCM}, {"CipherSuites": GCM}, GCM),
    ({"CipherSuites": CHACHA}, {"CipherSuites": GCM}, None),
]


def init(ctx: Test, foo_set: Settings, bar_set: Settings) -> T.Tuple[Tinc, Tinc]:
    """Initialize two nodes with the given settings; bar connects to foo."""
    foo, bar = ctx.node(), ctx.node()

    for node, settings in (foo, foo_set), (bar, bar_set):
        stdin = f"""
            init {node}
            set Port 0
            set DeviceType dummy
            set Address localhost
            set LogLevel 5
        """
        for key, value in settings.items():
            stdin += f"set {key} {value}\n"
        node.cmd("--force", stdin=stdin)

    foo.add_script(bar.script_up)
    bar.add_script(foo.script_up)

    foo.start()
    cmd.exchange(foo, bar)
    bar.cmd("add", "ConnectTo", foo.name)
    bar.start()

    return foo, bar


def read_log(node: Tinc) -> str:
    """Read a node's log file."""
    with open(node.sub("log"), "r", encoding="utf-8", errors="replace") as file:
        return file.read()


def node_line(node: Tinc, name: str) -> str:
    """Return the line of `dump nodes` for the named node."""
    out, _ = node.cmd("dump", "nodes")
    for line in out.splitlines():
        if line.startswith(f"{name} id "):
            return line
    raise RuntimeError(f"{name} not in dump nodes of {node}")


def check_dump(foo: Tinc, bar: Tinc, expected: T.Optional[str]) -> None:
    """Check the cipher suites shown by dump nodes and info."""

    for node, peer in (foo, bar), (bar, foo):
        log.info("dump nodes of %s shows the suites", node)
        # PathOrder's fields (the default list) may follow the suites
        check.is_in(" datasuite - metasuite -", node_line(node, node.name))

        if not expected:
            continue

        # The data channel key exchange starts a few seconds after the meta connection
        tail = f" datasuite {expected} metasuite {expected}"
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            line = node_line(node, peer.name)
            if tail in line:
                break
            time.sleep(0.5)
        check.is_in(tail, line)

        out, _ = node.cmd("info", peer.name)
        check.is_in(f"Cipher suite: data {expected}, meta {expected}\n", out)


def test(foo: Tinc, bar: Tinc, expected: T.Optional[str]) -> None:
    """Check that foo and bar agree on the expected suite, or fail to connect."""
    if expected is None:
        log.info("waiting for the refusal")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if "No matching cipher suites" in read_log(foo) + read_log(bar):
                break
            time.sleep(0.2)
        check.is_in("No matching cipher suites", read_log(foo) + read_log(bar))
        for node in foo, bar:
            check.not_in("uses cipher suite", read_log(node))
        check_dump(foo, bar, None)
        return

    log.info("waiting for both nodes to come up")
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    for node, peer in (foo, bar), (bar, foo):
        line = f"Meta connection with {peer.name} "
        text = read_log(node)
        check.is_in(line, text)
        check.is_in(f"uses cipher suite {expected}", text)
        for other in CHACHA, GCM:
            if other != expected:
                check.not_in(f"uses cipher suite {other}", text)

    check_dump(foo, bar, expected)


# AES-256-GCM needs OpenSSL: other builds run only the cases that never negotiate it
# (a PreferredCipherSuite they cannot run is ignored with a warning)
HAVE_GCM = Feature.OPENSSL in Tinc().features

for foo_settings, bar_settings, want in CASES:
    if not HAVE_GCM and (
        want != CHACHA or "CipherSuites" in {**foo_settings, **bar_settings}
    ):
        continue

    with Test(f"suites {foo_settings} / {bar_settings}") as context:
        node0, node1 = init(context, foo_settings, bar_settings)
        test(node0, node1, want)
