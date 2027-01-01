#!/usr/bin/env python3
"""Test that a tincd that refuses to start cleans up only what it made itself.

tinc-down and subnet-down undo what tinc-up and subnet-up did. If the network is already running,
the first tincd must not lose its addresses and routes, nor its pid file and control socket,
because a second one was started and refused.
"""

import os
import signal
import time
import typing as T

from testlib import check, util
from testlib.log import log
from testlib.proc import Tinc
from testlib.test import Test

KEY = "ed25519_key.priv"
RSA = "rsa_key.priv"
UP = ["tinc-up", "subnet-up"]
DOWN = ["subnet-down", "tinc-down"]


def make_node(ctx: Test) -> Tinc:
    """A node whose scripts leave marks."""
    node = ctx.node(init=True)
    node.cmd("set", "Port", str(util.random_port()))
    for name in UP + DOWN:
        path = node.sub(name)
        util.write_text(path, f"#!/bin/sh\necho {name} >> '{node.sub('marks')}'\n")
        os.chmod(path, 0o755)
    node.cmd("add", "Subnet", "192.0.2.0/24")
    return node


def socket_file(node: Tinc) -> str:
    """The control socket is beside the pid file."""
    return node.pid_file + ".socket"


def marks(node: Tinc) -> T.List[str]:
    """The scripts that ran, in order."""
    path = node.sub("marks")
    return util.read_text(path).split() if os.path.exists(path) else []


def refused(node: Tinc, *args: str) -> str:
    """Start a tincd that has to refuse; returns its log."""
    path = node.sub("refused.log")
    util.remove_file(path)
    tincd = node.tincd("-D", "--logfile", path, *args)
    tincd.communicate(timeout=20)
    text = util.read_text(path)
    log.info("the log: %s", text)
    check.equals(1, tincd.returncode)
    check.not_in("Ready", text)
    check.is_in("Terminating", text)
    return text


def spoiled(node: Tinc) -> None:
    """There is something else in the key file."""
    util.write_text(node.sub(KEY), "not a key\n")


def no_keys(node: Tinc) -> None:
    """There is no key of any kind."""
    os.remove(node.sub(KEY))
    if os.path.exists(node.sub(RSA)):
        os.remove(node.sub(RSA))


def bad_option(node: Tinc) -> None:
    """Refused later, when the configuration has been read for the most part."""
    node.cmd("set", "AddressFamily", "ipv5")


def same_port(node: Tinc) -> None:
    """Nothing has changed: the port is in use."""
    assert node


def other_port(node: Tinc) -> None:
    """The port is free, but the control socket is in use."""
    node.cmd("set", "Port", str(util.random_port()))


def test_not_running(ctx: Test, refuse: T.Callable[[Tinc], None]) -> None:
    """There is no other tincd: no script runs, no file is left."""
    node = make_node(ctx)
    refuse(node)
    refused(node)
    check.equals([], marks(node))
    check.false(os.path.exists(node.pid_file))
    check.false(os.path.exists(socket_file(node)))


def test_running(ctx: Test, refuse: T.Callable[[Tinc], None], why: str) -> None:
    """The network is already running: the first tincd does not notice the second one."""
    node = make_node(ctx)
    node.cmd("start")
    pid_file = util.read_text(node.pid_file)
    refuse(node)
    check.is_in(why, refused(node))
    check.equals(UP, marks(node))
    check.equals(pid_file, util.read_text(node.pid_file))
    check.true(os.path.exists(socket_file(node)))
    node.cmd("reload")
    check.is_in(node.name, node.cmd("dump", "nodes")[0])
    node.cmd("stop")
    check.equals(UP + DOWN, marks(node))


def test_normal(ctx: Test) -> None:
    """Every script runs once for each start and stop, and the files are removed."""
    node = make_node(ctx)
    for count in 1, 2:
        node.cmd("start")
        check.true(os.path.exists(socket_file(node)))
        node.cmd("stop")
        check.equals((UP + DOWN) * count, marks(node))
        check.false(os.path.exists(node.pid_file))
        check.false(os.path.exists(socket_file(node)))


def alive(pid: int) -> bool:
    """A dead process whose parent has not asked for its end is still listed: in a container, perhaps for ever."""
    try:
        return util.read_text(f"/proc/{pid}/stat").rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


def test_killed(ctx: Test) -> None:
    """A tincd that was killed left its files: the next one replaces them."""
    node = make_node(ctx)
    node.cmd("start")
    node.read_port()
    old = util.read_text(node.pid_file)
    os.kill(node.pid, signal.SIGKILL)
    while alive(node.pid):
        time.sleep(0.1)
    check.true(os.path.exists(socket_file(node)))
    node.cmd("start")
    assert old != util.read_text(node.pid_file)
    node.cmd("reload")
    node.cmd("stop")
    check.equals(UP + UP + DOWN, marks(node))


def test_disk_full(ctx: Test) -> None:
    """The pid file cannot be written: nothing is left of it, nor of the control socket."""
    node = make_node(ctx)
    os.symlink("/dev/full", node.pid_file)
    check.is_in("Cannot write control socket cookie file", refused(node))
    check.equals([], marks(node))
    check.false(os.path.lexists(node.pid_file))
    check.false(os.path.exists(socket_file(node)))


def wait_marks(node: Tinc, expected: T.List[str]) -> None:
    """Scripts run a moment after what causes them."""
    end = time.monotonic() + 20
    while marks(node) != expected and time.monotonic() < end:
        time.sleep(0.1)
    check.equals(expected, marks(node))


def test_standby(ctx: Test) -> None:
    """DeviceStandby: the device is enabled while another node is reachable."""
    node, peer = make_node(ctx), ctx.node(init=True)
    node.cmd("set", "DeviceStandby", "yes")
    peer.cmd("import", stdin=node.cmd("export")[0])
    node.cmd("import", stdin=peer.cmd("export")[0])
    peer.cmd("set", f"{node}.Address", "127.0.0.1")
    peer.cmd("set", "ConnectTo", node.name)
    util.remove_file(node.sub("subnet-up"))
    util.remove_file(node.sub("subnet-down"))
    node.cmd("start")
    check.equals([], marks(node))
    for count in 1, 2:
        peer.cmd("start")
        wait_marks(node, ["tinc-up", "tinc-down"] * (count - 1) + ["tinc-up"])
        peer.cmd("stop")
        wait_marks(node, ["tinc-up", "tinc-down"] * count)
    peer.cmd("start")
    wait_marks(node, ["tinc-up", "tinc-down"] * 2 + ["tinc-up"])
    node.cmd("stop")
    check.equals(["tinc-up", "tinc-down"] * 3, marks(node))


for how in spoiled, no_keys, bad_option:
    with Test(f"refused: {how.__name__}") as context:
        test_not_running(context, how)

for how, reason in (
    (same_port, "Unable to create any listening socket"),
    (spoiled, "there is no Ed25519 private key in it"),
    (other_port, "is still in use"),
):
    with Test(f"refused while the network is running: {how.__name__}") as context:
        test_running(context, how, reason)

with Test("a normal start and stop") as context:
    test_normal(context)

with Test("start after kill -9") as context:
    test_killed(context)

if os.path.exists("/dev/full"):
    with Test("the disk is full") as context:
        test_disk_full(context)

with Test("DeviceStandby") as context:
    test_standby(context)
