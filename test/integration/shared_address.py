#!/usr/bin/env python3
"""Test two nodes behind one router that share one UDP address, as seen by a third.

a and b both listen on the same port number, and the router has given that port to one of them, the
holder. r knows both at the router's address and this port. A direct packet does not say who it is for:
a probe that r meant for b reaches a, a cannot decrypt it, and takes its good session with r for a stuck one.

- r sends b no probe to that address while a is confirmed there, by none of the ways a probe can take,
  and says so once. a's session stays.
- When a is gone and b has the port, r finds b there, and the other way round.
"""

import select
import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import (
    Sender,
    drain,
    dump_line,
    field,
    padded_packet,
    udp_confirmed,
)
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryKeepaliveInterval 1
    set UDPDiscoveryInterval 1
    set UDPDiscoveryTimeout 4
    set Address 127.0.0.1
"""
FAILED = "Failed to decrypt and verify"
TAKEN = "Not probing"


class Router:
    """What r sends to front, the shared address, reaches the holder. What the holder sends to back,
    r's address as the two see it, reaches r from front. The other one's UDP gets lost.
    """

    def __init__(self) -> None:
        self.front, self.back = (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)
        )
        for sock in (self.front, self.back):
            sock.bind(("127.0.0.1", 0))
        self.port = int(self.front.getsockname()[1])
        self.r = 0
        self.holder: T.Optional[T.Tuple[str, int]] = None
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while self.running:
            for sock in select.select([self.front, self.back], [], [], 0.1)[0]:
                data, addr = sock.recvfrom(65536)
                if sock is self.front:
                    if self.holder:
                        self.back.sendto(data, self.holder)
                elif addr == self.holder:
                    self.front.sendto(data, ("127.0.0.1", self.r))

    def stop(self) -> None:
        """End the thread and close the socket."""
        self.running = False
        self.thread.join()
        self.front.close()
        self.back.close()


def free_port(ip: str) -> int:
    """A UDP port that is free at ip."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((ip, 0))
        return int(sock.getsockname()[1])


class Net:
    """r, and a and b behind the router. Each of the two listens on its own loopback address, on the
    router's port, so that r sees both of them at 127.0.0.1 and this port.
    own_way: b's UDP to r does not pass the router. own_port: b listens on another port.
    """

    def __init__(
        self, ctx: Test, extra: str, own_way: bool = False, own_port: bool = False
    ) -> None:
        self.router = Router()
        self.sender = Sender("10.98.1.1", "10.98.2.1")
        for target in (self._traffic, lambda: drain(self.sender)):
            threading.Thread(target=target, daemon=True).start()
        self.r = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {self.sender.path}\nadd Subnet 10.98.1.1/32\n"
            + extra
        )
        self.r.start()
        self.router.r = self.r.port
        self.where: T.Dict[str, T.Tuple[str, int]] = {}
        self.a = self._behind(ctx, "127.0.0.2", self.router.port, False)
        port = free_port("127.0.0.3") if own_port else self.router.port
        self.b = self._behind(ctx, "127.0.0.3", port, own_way)
        self.router.thread.start()

    def _behind(self, ctx: Test, ip: str, port: int, own_way: bool) -> Tinc:
        node = ctx.node(
            init=INIT
            + f"set DeviceType dummy\nset Port {port}\nset ListenAddress {ip} {port}\n"
            + f"add Subnet 10.98.{ip[-1]}.1/32\n"
        )
        cmd.exchange(self.r, node)
        node.cmd("add", "ConnectTo", self.r.name)
        # Its way out is the router
        way_out = self.router.back.getsockname()[1]
        if own_way:
            # Without traffic it would send r nothing, and r could not learn where it is
            node.cmd("set", f"{self.r}.UDPKeepalive", "1")
        else:
            node.cmd("set", f"{self.r}.UDPAddress", f"127.0.0.1 {way_out}")
        self.where[node.name] = ip, port
        return node

    def _traffic(self) -> None:
        """r sends to both: without traffic it looks for no UDP address."""
        packets = [padded_packet("10.98.1.1", f"10.98.{i}.1", 0) for i in (2, 3)]
        while self.sender.running:
            packets.reverse()
            self.sender.packet = packets[0]
            time.sleep(0.31)

    def give(self, node: Tinc) -> None:
        """The router gives the port to node."""
        self.router.holder = self.where[node.name]

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.sender.stop()
        self.router.stop()


def both(net: Net, holder: Tinc, other: Tinc) -> None:
    """Start the holder, then the other, and wait until r knows both at the shared address."""
    net.give(holder)
    holder.start()
    wait_for("r confirms the holder", lambda: udp_confirmed(net.r, holder.name))
    other.start()
    where = f" at 127.0.0.1 port {net.router.port} "
    wait_for(
        "r has a key with the other", lambda: field(net.r, other.name, "status") & 2 > 0
    )
    check.is_in(where, dump_line(net.r, holder.name))
    check.is_in(where, dump_line(net.r, other.name))


def quiet(net: Net, holder: Tinc, other: Tinc) -> None:
    """The holder gets nothing that is meant for the other."""
    both(net, holder, other)
    # Longer than the 10 s after which a bad packet makes the holder ask for new keys
    time.sleep(13)
    text = read_log(holder)
    log.info(
        "%d packets the holder cannot read, %d new keys",
        text.count(FAILED),
        text.count("restarting SPTPS"),
    )
    check.equals(0, text.count(FAILED))
    check.equals(0, text.count("restarting SPTPS"))
    check.true(udp_confirmed(net.r, holder.name))
    check.false(udp_confirmed(net.r, other.name))
    said = [x for x in read_log(net.r).splitlines() if TAKEN in x]
    check.equals(1, len(said))
    check.is_in(
        f"{TAKEN} {other} at 127.0.0.1 port {net.router.port} while {holder} ", said[0]
    )


def test_edge(ctx: Test) -> None:
    """The address of the other's edges, and the one it has at home."""
    with Net(ctx, "") as net:
        quiet(net, net.a, net.b)


def test_edge_swapped(ctx: Test) -> None:
    """The same with the names the other way round: the order in tinc's trees does not matter."""
    with Net(ctx, "") as net:
        quiet(net, net.b, net.a)


def test_keepalive(ctx: Test) -> None:
    """UDPKeepalive keeps tinc's old rules: a probe to an edge's address and one to the address at home."""
    with Net(ctx, "") as net:
        for node in (net.a, net.b):
            net.r.cmd("set", f"{node}.UDPKeepalive", "1")
        net.r.cmd("reload")
        quiet(net, net.a, net.b)


def test_pin(ctx: Test) -> None:
    """The other is pinned to the shared address."""
    with Net(ctx, "") as net:
        net.r.cmd("set", f"{net.b}.UDPAddress", f"127.0.0.1 {net.router.port}")
        net.r.cmd("reload")
        quiet(net, net.a, net.b)


def test_path_order(ctx: Test) -> None:
    """PathOrder's own probes: its first step."""
    with Net(ctx, "set PathOrder udp4,tcp4\n") as net:
        quiet(net, net.a, net.b)


def test_path_order_retry(ctx: Test) -> None:
    """PathOrder tries an entry that is down again after a minute."""
    with Net(ctx, "set PathOrder udp4,tcp4\n") as net:
        both(net, net.a, net.b)
        again = f"trying udp4 to {net.b} for 5 s (re-check"
        wait_for("the retry", lambda: again in read_log(net.r), 80)
        time.sleep(6)
        check.equals(0, read_log(net.a).count(FAILED))
        check.equals(1, read_log(net.r).count(TAKEN))


def test_path_order_search(ctx: Test) -> None:
    """b answers from another address. PathOrder still looks for a better one for a while: the shared one."""
    with Net(ctx, "set PathOrder udp4,tcp4\n", own_way=True) as net:
        net.give(net.a)
        net.a.start()
        wait_for("r confirms a", lambda: udp_confirmed(net.r, net.a.name))
        net.b.start()
        wait_for("r confirms b", lambda: udp_confirmed(net.r, net.b.name))
        check.is_in(" at 127.0.0.3 port ", dump_line(net.r, net.b.name))
        time.sleep(8)
        text = read_log(net.a)
        log.info("%d packets the holder cannot read", text.count(FAILED))
        check.equals(0, text.count(FAILED))
        for node in (net.a, net.b):
            check.true(udp_confirmed(net.r, node.name))


def test_own_ports(ctx: Test) -> None:
    """Two nodes that do not share a port are probed as ever."""
    with Net(ctx, "", own_way=True, own_port=True) as net:
        net.give(net.a)
        for node in (net.a, net.b):
            node.start()
        for node in (net.a, net.b):
            wait_for("r confirms it", lambda n=node: udp_confirmed(net.r, n.name))  # type: ignore
        time.sleep(12)
        text = read_log(net.r)
        for node in (net.a, net.b):
            log.info(
                "found after %d probes",
                text.count(f"Sending UDP probe length 18 to {node} "),
            )
            check.equals(0, read_log(node).count(FAILED))
        check.not_in(TAKEN, text)


def test_alone(ctx: Test) -> None:
    """A node alone behind its router is probed as ever."""
    with Net(ctx, "") as net:
        net.give(net.a)
        net.a.start()
        wait_for("r confirms it", lambda: udp_confirmed(net.r, net.a.name))
        time.sleep(12)
        text = read_log(net.r)
        log.info(
            "found after %d probes",
            text.count(f"Sending UDP probe length 18 to {net.a} "),
        )
        check.equals(0, read_log(net.a).count(FAILED))
        check.not_in(TAKEN, text)


def moves(net: Net, old: Tinc, new: Tinc, limit: float) -> None:
    """old is gone, the router gives its port to new: r finds new there."""
    old.cmd("stop")
    net.give(new)
    start = time.monotonic()
    wait_for(f"r finds {new}", lambda: udp_confirmed(net.r, new.name), limit)
    log.info("found after %.1f s", time.monotonic() - start)
    check.equals(0, read_log(new).count("restarting SPTPS"))


def test_handed_over(ctx: Test) -> None:
    """The port goes from a to b, and back to a."""
    with Net(ctx, "") as net:
        a, b = net.a, net.b
        both(net, a, b)
        moves(net, a, b, 6)
        a.cmd("start", "--logfile", a.sub("log"))
        wait_for("a is back", lambda: field(net.r, a.name, "status") & 2 > 0)
        moves(net, b, a, 6)


def test_silent_holder(ctx: Test) -> None:
    """a keeps its connection with r, but the port is b's now: a's confirmation ends by itself, and
    one round later r finds b."""
    with Net(ctx, "") as net:
        both(net, net.a, net.b)
        net.give(net.b)
        wait_for("a is not confirmed", lambda: not udp_confirmed(net.r, net.a.name), 12)
        start = time.monotonic()
        wait_for("r finds b", lambda: udp_confirmed(net.r, net.b.name), 6)
        log.info("found after %.1f s", time.monotonic() - start)


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "the edge's address": test_edge,
    "the edge's address, names swapped": test_edge_swapped,
    "UDPKeepalive, tinc's old rules": test_keepalive,
    "a pinned address": test_pin,
    "PathOrder, its first step": test_path_order,
    "PathOrder, its retry": test_path_order_retry,
    "PathOrder, its search": test_path_order_search,
    "two ports": test_own_ports,
    "one node alone": test_alone,
    "the port handed over, both ways": test_handed_over,
    "the holder falls silent": test_silent_holder,
}

run_cases(CASES)
