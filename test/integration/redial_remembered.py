#!/usr/bin/env python3
"""Test that every dial round tries the remembered address of a peer, not only the first.

spoke's only ConnectTo is hub. Once they were connected, hosts/hub names hub by a name
that does not resolve: a laptop whose DNS works only through the VPN. hub is away for at
least two failed rounds. A failed round left the address cache at its end, and only the
change to the next address family started it again. So before this fix the later rounds
did not dial the remembered address (cache/hub) when it belongs to the first family of
the order (IPv6 in the default order), nor at all when an old option keeps tinc's own
rules for the pair (one pass, no order). Then spoke stayed away for as long as the name
did not resolve, although hub was back.

- hub remembered at 127.0.0.1 or at ::1: with the default order, with a PathOrder that
  starts with this family, and with UDPKeepalive and DataOverTCP set for the pair: spoke
  is back in the first round after hub's return. (The default order with 127.0.0.1 worked
  before too.)
- The waits between the rounds still grow by 5 s up to MaxTimeout, and each round dials
  each address once.
- The remembered address is out of date (hub moved to another port) and the Address line
  is right: both are tried in the same round.
- TCPPull = no: the remembered address is never dialled.
"""

import re
import socket
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm, wait_for, wait_script
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

INIT = "set AutoConnect no\nset LogLevel 5\nset PingTimeout 3\n"
NO_NAME = "hub.invalid"  # RFC 6761: never resolves
FAILED = "Could not set up a meta connection to"
RELOAD = "Got 'reload' command"
MAX_TIMEOUT = 10
# One wait of MaxTimeout, its jitter (up to 1 s), and time to connect on a busy machine
BACK = MAX_TIMEOUT + 1 + 5


def have_ipv6() -> bool:
    """Is there an IPv6 loopback address?"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


def rounds(spoke: Tinc, skip: int) -> T.List[str]:
    """The log of each failed dial round after the first skip characters of the log."""
    return re.split(rf"{FAILED} .*", read_log(spoke)[skip:])[:-1]


def dials(text: str) -> T.List[str]:
    """The addresses dialled in this part of the log."""
    return re.findall(r"Trying to connect to \S+ \((.*)\)", text)


def connected_once(
    ctx: Test, address: str, path_order: str = "", old_options: bool = False
) -> T.Tuple[Tinc, Tinc, int]:
    """spoke was connected to hub at address and remembers it, then hub stopped.
    Returns them and the length of spoke's log at that moment."""
    hub = ctx.node(init=INIT)
    spoke = ctx.node(init=INIT + f"set MaxTimeout {MAX_TIMEOUT}\n")
    hub.start()
    cmd.exchange(spoke, hub)
    spoke.cmd("add", "ConnectTo", hub.name)
    spoke.cmd("set", f"{hub}.Address", address)
    if path_order:
        spoke.cmd("set", "PathOrder", path_order)
    if old_options:
        for node, peer in ((spoke, hub), (hub, spoke)):
            node.cmd("set", f"{peer}.UDPKeepalive", "20")
            node.cmd("set", f"{peer}.DataOverTCP", "yes")
        hub.cmd("reload")
    spoke.add_script(hub.script_up)
    spoke.add_script(hub.script_down)
    spoke.start()
    wait_script(spoke, hub.script_up)
    check.file_exists(spoke.sub(f"cache/{hub}"))
    return spoke, hub, len(read_log(spoke))


def stop(spoke: Tinc, hub: Tinc) -> None:
    """Stop hub and wait until spoke has noticed."""
    hub.cmd("stop")
    wait_script(spoke, hub.script_down)


def wait_rounds(spoke: Tinc, skip: int, count: int) -> None:
    """Wait for count failed rounds."""
    wait_for(
        f"{count} failed rounds",
        lambda: len(rounds(spoke, skip)) >= count,
        count * (MAX_TIMEOUT + 5),
    )


def check_back(spoke: Tinc, hub: Tinc) -> None:
    """hub is up again: spoke is back within one wait."""
    start = time.monotonic()
    got = spoke[hub.script_up].wait(BACK)
    took = time.monotonic() - start
    log.info("back after %.1f s: %s", took, "yes" if got else "NO")
    check.true(got is not None)


def test_no_name(
    ctx: Test, address: str, path_order: str, count: int, old_options: bool = False
) -> None:
    """The name does not resolve: spoke comes back by the address it remembers."""
    log.info("remembered: %s, PathOrder: %s", address, path_order or "not set")
    spoke, hub, _ = connected_once(ctx, address, path_order, old_options)
    # Every set makes spoke reload, which starts its waits at 5 s again and closes the
    # connection if hosts/hub is new to it: look only at what follows the last reload.
    # "reload" waits for the answer, so the one start() caused is over too
    spoke.cmd("reload")
    count_before = read_log(spoke).count(RELOAD)
    spoke.cmd("set", f"{hub}.Address", NO_NAME)
    wait_for("the reload", lambda: read_log(spoke).count(RELOAD) > count_before)
    skip = read_log(spoke).rindex(RELOAD)
    stop(spoke, hub)
    wait_rounds(spoke, skip, count)

    # The first round may start behind the address that was just in use
    expect = [f"{address} port {hub.port}"]
    for text in rounds(spoke, skip)[1:]:
        check.equals(expect, dials(text))
    waits = re.findall(r"outgoing connection in (\d+) seconds", read_log(spoke)[skip:])
    check.equals(["5", "10", "10"][:count], waits[:count])

    hub.cmd("start")
    check_back(spoke, hub)


def test_out_of_date(ctx: Test) -> None:
    """hub moved: the Address line is tried in the same round as the remembered address."""
    spoke, hub, skip = connected_once(ctx, "127.0.0.1")
    stop(spoke, hub)
    old, new = hub.port, hub.randomize_port()
    hub.cmd("set", "Port", str(new))
    spoke.cmd("set", f"{hub}.Port", str(new))
    wait_rounds(spoke, skip, 2)
    expect = [f"127.0.0.1 port {old}", f"127.0.0.1 port {new}"]
    check.equals(expect, dials(rounds(spoke, skip)[1]))
    hub.cmd("start")
    check_back(spoke, hub)


def test_no_tcp_pull(ctx: Test) -> None:
    """TCPPull = no: only the Address lines, in every round."""
    spoke, hub, _ = connected_once(ctx, "127.0.0.1")
    spoke.cmd("set", f"{hub}.TCPPull", "no")
    spoke.cmd("set", f"{hub}.Address", NO_NAME)
    spoke.cmd("stop")
    skip = len(read_log(spoke))
    hub.cmd("stop")
    spoke.cmd("start", "--logfile", spoke.sub("log"))
    wait_rounds(spoke, skip, 3)
    check.equals([[], [], []], [dials(text) for text in rounds(spoke, skip)[:3]])
    log.info("the name resolves again")
    spoke.cmd("set", f"{hub}.Address", "127.0.0.1")
    hub.cmd("start")
    check_back(spoke, hub)


ADDRESSES = {"127.0.0.1": "tcp4, udp4, tcp6, udp6"}
if have_ipv6():
    ADDRESSES["::1"] = "tcp6, udp6, tcp4, udp4"
else:
    log.info("no IPv6 on this machine: testing IPv4 only")

for addr, order in ADDRESSES.items():
    with Test(f"only {addr} is remembered") as context:
        test_no_name(context, addr, "", 3)
    with Test(f"only {addr} is remembered, PathOrder") as context:
        test_no_name(context, addr, order, 2)
    with Test(f"only {addr} is remembered, UDPKeepalive, DataOverTCP") as context:
        test_no_name(context, addr, "", 2, old_options=True)

with Test("the remembered address is out of date") as context:
    test_out_of_date(context)

with Test("TCPPull = no never dials the remembered address") as context:
    test_no_tcp_pull(context)
