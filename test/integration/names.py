#!/usr/bin/env python3
"""Test how names in Address, Proxy and UDPAddress are looked up beside the main loop.

tincd used to call getaddrinfo() in its main loop: while a name server did not answer, all
of tincd stood still. Now a thread asks, and the main loop goes on with what it knows. The
test has its own name server, which can be as slow as it likes.

- An ordinary name server: nothing changes. A name above a number is dialled first, also if
  that number drops everything, and no round fails before the name is answered.
- A name that is answered late (3 s): its round fails after one second, and the address is
  dialled when the answer comes, not in the next round. If it is of no use, the next round
  starts when it should. The order of PathOrder holds, and a family that it does not name is
  never dialled.
- A reload meanwhile: an answer for an Address or a ConnectTo that is gone is not used.
- A name that was answered once is dialled from memory while the name server is silent. If
  its address changed and the name server answers, only the new one is dialled.
- If the thread cannot be started, tincd looks names up in its main loop, as it used to.
- The name of the proxy, and UDPAddress at a reload: the old pin stays until the answer.
"""

import functools
import re
import resource
import socket
import time
import typing as T

from testlib import check, cmd, dns
from testlib.dns import dials, set_addresses, start, up, when
from testlib.log import log
from testlib.pin import read_log, stop_on_sigterm
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()
dns.own_names()
server = dns.Dns()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set PingTimeout 4
"""
FAILED = "Could not set up a meta connection to"
NAME = "hub.test"
LATE = 3.0  # more than the second a round waits, less than the wait for the next round
SOON = 4.0  # in the first round: the next one is at 1 + 5 s or later


def pair(ctx: Test, *lines: str, extra: str = "") -> T.Tuple[Tinc, Tinc]:
    """spoke (not started) has a ConnectTo for hub (started), whose Address lines are these.
    PORT stands for hub's port."""
    hub = ctx.node(init=INIT)
    spoke = ctx.node(init=INIT + extra)
    hub.start()
    cmd.exchange(spoke, hub)
    spoke.cmd("add", "ConnectTo", hub.name)
    # neither remembered addresses nor those of the edges
    spoke.cmd("set", f"{hub}.TCPPull", "no")
    set_addresses(spoke, hub, *(line.replace("PORT", str(hub.port)) for line in lines))
    return spoke, hub


def closed_port() -> int:
    """A port that refuses connections."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def reset_server(delay: float, *addresses: str) -> None:
    """hub.test has these addresses, and the answer takes this long."""
    server.names = {NAME: list(addresses)}
    server.delay = {NAME: delay}
    server.silent = set()


def test_ordinary(ctx: Test, punch: str) -> None:
    """Only a name, an ordinary name server: connected at once, without a failed round."""
    reset_server(0.05, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT", extra=f"set TCPHolePunch {punch}")
    begin = start(spoke)
    took = up(spoke, hub) - begin
    log.info("connected after %.2f s", took)
    check.greater(SOON, took)
    check.not_in(FAILED, read_log(spoke))
    check.equals(["127.0.0.2"], dials(spoke))


def test_order(ctx: Test) -> None:
    """Two names above a number that works: the first name is dialled first."""
    reset_server(0.1, "127.0.0.3", "127.0.0.2")
    server.names["second.test"] = ["127.0.0.4"]
    spoke, hub = pair(ctx, f"{NAME} 1", "second.test 1", "127.0.0.1 PORT")
    start(spoke)
    up(spoke, hub)
    # Of a name with more than one address tinc dials the last one first
    found = socket.getaddrinfo(NAME, 1, type=socket.SOCK_STREAM)
    last_first = [str(info[4][0]) for info in found][::-1]
    check.equals([*last_first, "127.0.0.4", "127.0.0.1"], dials(spoke))


def test_above_hole(ctx: Test) -> None:
    """A name above a number that drops everything: that number must not delay us."""
    reset_server(0.05, "127.0.0.2")
    hole = dns.Hole()
    spoke, hub = pair(ctx, f"{NAME} PORT", str(hole), extra="set PingTimeout 10")
    begin = start(spoke)
    took = up(spoke, hub) - begin
    log.info("connected after %.2f s", took)
    check.greater(SOON, took)
    check.equals(["127.0.0.2"], dials(spoke))


def test_late(ctx: Test) -> None:
    """The answer is late: the main loop goes on, and the address is dialled when it comes."""
    reset_server(LATE, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    called = time.monotonic()  # tincd runs before the command that starts it has ended
    begin = start(spoke)
    pulse = dns.Pulse(spoke)
    ended = when(spoke, FAILED)
    failed = ended - begin
    took = up(spoke, hub) - begin
    log.info("the round failed after %.2f s, connected after %.2f s", failed, took)
    check.greater(dns.STANDSTILL, pulse.stop())
    check.greater(LATE, failed)
    check.greater(ended - called, 0.7)
    # The next round would be at 1 + 5 s or later
    check.greater(LATE + 2.5, took)


def test_late_joins(ctx: Test) -> None:
    """The answer comes while the round dials a number in vain: it joins that round."""
    reset_server(2, "127.0.0.2")
    hole = dns.Hole()
    spoke, hub = pair(ctx, str(hole), f"{NAME} PORT")
    start(spoke)
    up(spoke, hub)
    check.equals(["127.0.0.1", "127.0.0.2"], dials(spoke))
    check.not_in(FAILED, read_log(spoke))


def test_late_useless(ctx: Test) -> None:
    """The late address is dead: the next round starts when it should."""
    reset_server(LATE, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} {closed_port()}")
    begin = start(spoke)
    first = when(spoke, FAILED) - begin
    second = when(spoke, rf"(?s){FAILED}.*{FAILED}") - begin
    log.info("rounds failed after %.2f and %.2f s", first, second)
    check.greater(second - first, 5)
    check.greater(8, second - first)
    waits = re.findall(r"outgoing connection in (\d+) seconds", read_log(spoke))
    check.equals(["5", "10"], waits)
    # The late answer, and the second round from memory
    check.equals(["127.0.0.2", "127.0.0.2"], dials(spoke))
    assert hub


def test_late_path_order(ctx: Test, order: str, want: T.List[str]) -> None:
    """The families of a late answer are dialled in PathOrder's order, or not at all."""
    reset_server(LATE, "127.0.0.2", "::1")
    spoke, hub = pair(ctx, f"{NAME} {closed_port()}", extra=f"set PathOrder {order}")
    start(spoke)
    when(spoke, rf"(?s){FAILED}.*{FAILED}")
    # The first round had no address, then came the answer, and then the second round
    check.equals([*want, *want], dials(spoke))
    assert hub


def test_line_gone(ctx: Test) -> None:
    """While the question is open the Address line is replaced: the answer is not dialled."""
    reset_server(LATE, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    start(spoke)
    when(spoke, FAILED)
    set_addresses(spoke, hub, f"127.0.0.1 {closed_port()}")
    spoke.cmd("reload")
    when(spoke, f"Looked up {NAME}")
    when(spoke, rf"(?s){FAILED}.*{FAILED}")
    check.equals(["127.0.0.1"], dials(spoke))


def test_connect_to_gone(ctx: Test) -> None:
    """While the question is open the ConnectTo is removed, and the node with it."""
    reset_server(LATE, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    start(spoke)
    when(spoke, FAILED)
    spoke.cmd("del", "ConnectTo", hub.name)
    spoke.cmd("reload")
    spoke.cmd("purge")
    when(spoke, f"Looked up {NAME}")
    time.sleep(0.5)
    check.equals([], dials(spoke))
    spoke.cmd("pid")


def test_retry(ctx: Test) -> None:
    """tinc retry while the question is open: a new round, but no second question."""
    reset_server(LATE, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    start(spoke)
    when(spoke, FAILED)
    spoke.cmd("retry")
    when(spoke, rf"(?s){FAILED}.*{FAILED}", 1)
    up(spoke, hub)
    check.equals(1, read_log(spoke).count(f"Looked up {NAME}"))


def test_stop(ctx: Test) -> None:
    """tinc stop does not wait for the answer."""
    reset_server(0, "127.0.0.2")
    server.silent = {NAME}
    spoke, hub = pair(ctx, f"{NAME} PORT")
    start(spoke)
    when(spoke, FAILED)
    begin = time.monotonic()
    spoke.cmd("stop")
    # The question would end after 5 s (musl) or 10 s (glibc)
    check.greater(SOON, time.monotonic() - begin)
    check.is_in("Terminating", read_log(spoke))
    assert hub


def test_memory(ctx: Test) -> None:
    """Answered once, then the name server is silent: hub comes back by the old answer."""
    reset_server(0.05, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    start(spoke)
    up(spoke, hub)
    server.silent = {NAME}
    skip = len(read_log(spoke))
    pulse = dns.Pulse(spoke)
    hub.cmd("stop")
    when(spoke, FAILED, skip=skip)
    skip = len(read_log(spoke))
    hub.cmd("start")
    begin = time.monotonic()
    # A round that asks: the name gets its moment, and then comes the old answer
    spoke.cmd("retry")
    took = when(spoke, "Trying to connect to", skip=skip) - begin
    log.info("the old answer was dialled after %.2f s", took)
    check.greater(0.6, took)
    up(spoke, hub, skip=skip)
    check.equals(["127.0.0.2"], dials(spoke, skip))
    check.greater(dns.STANDSTILL, pulse.stop())


def test_moved(ctx: Test, dead_above: bool) -> None:
    """hub has another address, its name says so: only that one is dialled, at its turn."""
    reset_server(0.05, "127.0.0.2")
    hole = dns.Hole()
    above = [str(hole)] if dead_above else []
    spoke, hub = pair(ctx, *above, f"{NAME} PORT")
    hub.cmd("set", "ListenAddress", f"127.0.0.2 {hub.port}")
    hub.cmd("stop")
    hub.cmd("start")
    start(spoke)
    up(spoke, hub)
    hub.cmd("stop")
    hub.cmd("set", "ListenAddress", f"127.0.0.3 {hub.port}")
    reset_server(0.05, "127.0.0.3")
    when(spoke, FAILED)
    hub.cmd("start")
    skip = read_log(spoke).rindex(FAILED)
    up(spoke, hub, 15, skip)
    # One round was enough after hub's return, and it did not dial the old address
    check.equals(1, read_log(spoke)[skip:].count(FAILED))
    check.equals(["127.0.0.1"] * len(above) + ["127.0.0.3"], dials(spoke, skip))


def test_moved_while_up(ctx: Test) -> None:
    """hub's name changes twice while its connection is up, and something else asks for it
    meanwhile. After the loss hub is dialled at its newest address, not at one in between.
    """
    reset_server(0.05, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT", extra="set MaxTimeout 5")
    start(spoke)
    up(spoke, hub)
    # Nobody answers to this name: its rounds ask for hub's name again and again
    spoke.cmd("add", "ConnectTo", "nobody")
    set_addresses(spoke, "nobody", f"{NAME} {hub.port}")
    spoke.cmd("reload")
    for address in "127.0.0.3", "127.0.0.4":
        reset_server(0.05, address)
        when(spoke, rf"Trying to connect to nobody \({address} ")
    check.equals(["127.0.0.2"], dials(spoke, peer=hub.name))

    skip = len(read_log(spoke))
    hub.cmd("stop")
    hub.cmd("set", "ListenAddress", f"127.0.0.4 {hub.port}")
    hub.cmd("start")
    up(spoke, hub, skip=skip)
    check.equals({"127.0.0.4"}, set(dials(spoke, skip, hub.name)))


def test_no_thread(ctx: Test) -> None:
    """The system allows no more threads: one line in the log, and names work as before."""
    reset_server(1, "127.0.0.2")
    spoke, hub = pair(ctx, f"{NAME} PORT")
    spoke.cmd("del", "ConnectTo", hub.name)
    start(spoke)
    # tincd has asked nothing yet, so it has no thread. It must not get one now.
    spoke.read_port()
    limits = resource.prlimit(spoke.pid, resource.RLIMIT_NPROC)
    resource.prlimit(spoke.pid, resource.RLIMIT_NPROC, (0, limits[1]))
    try:
        spoke.cmd("add", "ConnectTo", hub.name)
        up(spoke, hub)
        text = read_log(spoke)
        check.equals(1, text.count("Could not start a thread for looking up names"))
        check.not_in(FAILED, text)
        check.equals(["127.0.0.2"], dials(spoke))
    finally:
        # The leak check of a sanitizer build needs a process of its own when tincd ends
        resource.prlimit(spoke.pid, resource.RLIMIT_NPROC, limits)


def test_proxy(ctx: Test) -> None:
    """The proxy's name is answered late: the main loop goes on, and then uses it."""
    server.names = {"proxy.test": ["127.0.0.5"]}
    server.delay = {"proxy.test": LATE}
    with socket.create_server(("127.0.0.5", 0)) as proxy:
        port = proxy.getsockname()[1]
        spoke, hub = pair(
            ctx, "127.0.0.1 PORT", extra=f"set Proxy socks5 proxy.test {port}"
        )
        begin = start(spoke)
        pulse = dns.Pulse(spoke)
        proxy.settimeout(10)
        proxy.accept()[0].close()
        took = time.monotonic() - begin
        log.info("the proxy was dialled after %.2f s", took)
        check.greater(dns.STANDSTILL, pulse.stop())
        check.greater(LATE + 2.5, took)
        check.is_in(f"Using proxy at proxy.test port {port}", read_log(spoke))
    assert hub


def test_pin(ctx: Test) -> None:
    """UDPAddress gets a name and a reload: the old pin stays until the answer comes."""
    server.names = {"pin.test": ["127.0.0.7"], "start.test": ["127.0.0.6"]}
    server.delay = {"pin.test": LATE}
    spoke, hub = pair(ctx, "127.0.0.1 PORT")
    spoke.cmd("set", f"{hub}.UDPAddress", f"start.test {hub.port}")
    start(spoke)
    up(spoke, hub)
    pinned = rf"UDP address of {hub} pinned to 127.0.0"
    no_longer = f"UDP address of {hub} is no longer pinned"
    check.true(re.search(rf"{pinned}.6 port {hub.port}", read_log(spoke)))
    pulse = dns.Pulse(spoke)
    spoke.cmd("set", f"{hub}.UDPAddress", f"pin.test {hub.port}")
    when(spoke, rf"{pinned}.7 port {hub.port}")
    check.greater(dns.STANDSTILL, pulse.stop())
    check.not_in(no_longer, read_log(spoke))
    # As before: without any answer there is no pin
    spoke.cmd("set", f"{hub}.UDPAddress", f"gone.test {hub.port}")
    when(spoke, f"Could not resolve UDPAddress gone.test of {hub}")
    when(spoke, no_longer)


def is_root() -> bool:
    """Are we root outside of our own namespace too?"""
    with open("/proc/self/uid_map", encoding="utf-8") as file:
        return file.read().split()[1] == "0"


def have_ipv6() -> bool:
    """Is there an IPv6 loopback address?"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "only a name, TCPHolePunch = no": lambda ctx: test_ordinary(ctx, "no"),
    "only a name, TCPHolePunch = yes": lambda ctx: test_ordinary(ctx, "yes"),
    "names above a number": test_order,
    "a name above a number that drops everything": test_above_hole,
    "a late answer": test_late,
    "a late answer joins the round": test_late_joins,
    "a late answer of no use": test_late_useless,
    "the Address line is gone": test_line_gone,
    "the ConnectTo is gone": test_connect_to_gone,
    "tinc retry": test_retry,
    "tinc stop": test_stop,
    "the last good answer": test_memory,
    "a new address": lambda ctx: test_moved(ctx, False),
    "a new address below a dead number": lambda ctx: test_moved(ctx, True),
    "a new address while connected": test_moved_while_up,
    "no thread": test_no_thread,
    "the name of the proxy": test_proxy,
    "a name in UDPAddress": test_pin,
}

if is_root():
    del CASES["no thread"]  # that limit is not for root

if have_ipv6():
    V4, V6 = "127.0.0.2", "::1"
    for path_order, dialled in {
        "tcp6, udp6, tcp4, udp4": [V6, V4],
        "tcp4, udp4, tcp6, udp6": [V4, V6],
        "tcp6, udp6": [V6],
        "tcp4, udp4": [V4],
    }.items():
        CASES[f"a late answer with PathOrder {path_order}"] = functools.partial(
            test_late_path_order, order=path_order, want=dialled
        )

run_cases(CASES)
