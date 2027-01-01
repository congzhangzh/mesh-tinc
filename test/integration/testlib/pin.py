"""Helpers for the UDPAddress (UDP pin) tests."""

import collections
import os
import re
import select
import signal
import socket
import struct
import sys
import threading
import time
import typing as T
from contextlib import contextmanager

from . import check, cmd
from .log import log
from .proc import Tinc
from .test import Test


def stop_on_sigterm() -> None:
    """meson stops a test that times out with SIGTERM. Turn it into an exception,
    so that the Test context managers still stop every tincd the test started."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))


STATUS_UDP_CONFIRMED = 0x0080
STATUS_UDP_PINNED = 0x2000

# Only ConnectTo makes connections: a connection the peer made is not
# re-established by us after a reload closes it, and that would make the test flaky.
TIMERS = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryInterval 1
    set UDPDiscoveryKeepaliveInterval 1
    set UDPDiscoveryTimeout 3
"""


class Relay:  # pylint: disable=too-many-instance-attributes
    """A UDP relay on 127.0.0.1 that forwards datagrams to a port and passes the replies back.
    strict: only those that come from that port, as a firewall would; the others are strays.
    """

    def __init__(
        self, target_port: int, port: int = 0, delay: float = 0, strict: bool = False
    ) -> None:
        self.strict = strict
        self.strays = 0
        self.delay = delay
        self.queue: T.Deque[T.Tuple[float, socket.socket, bytes, T.Any]] = (
            collections.deque()
        )
        self.target = ("127.0.0.1", target_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.port = self.sock.getsockname()[1]
        self.upstream: T.Dict[T.Tuple[str, int], socket.socket] = {}
        self.forwarded = 0
        self.returned = 0
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        log.info("relay 127.0.0.1:%d -> %s:%d started", self.port, *self.target)

    def _send(self, sock: socket.socket, data: bytes, addr: T.Any) -> None:
        if self.delay:
            self.queue.append((time.monotonic() + self.delay, sock, data, addr))
        else:
            sock.sendto(data, addr)

    def _run(self) -> None:
        while self._running:
            while self.queue and self.queue[0][0] <= time.monotonic():
                _, sock, data, addr = self.queue.popleft()
                sock.sendto(data, addr)
            clients = {s: addr for addr, s in self.upstream.items()}
            ready, _, _ = select.select(
                [self.sock, *clients], [], [], 0.002 if self.delay else 0.1
            )
            for sock in ready:
                data, addr = sock.recvfrom(65536)
                if sock is self.sock:
                    up = self.upstream.get(addr)
                    if up is None:
                        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        up.bind(("127.0.0.1", 0))
                        self.upstream[addr] = up
                    self._send(up, data, self.target)
                    self.forwarded += 1
                elif self.strict and addr != self.target:
                    self.strays += 1
                else:
                    self._send(self.sock, data, clients[sock])
                    self.returned += 1

    def stop(self) -> None:
        """Stop relaying and close every socket."""
        if not self._running:
            return
        self._running = False
        self._thread.join()
        for sock in (self.sock, *self.upstream.values()):
            sock.close()
        log.info(
            "relay 127.0.0.1:%d stopped (%d out, %d back)",
            self.port,
            self.forwarded,
            self.returned,
        )


@contextmanager
def held_ports(count: int) -> T.Iterator[T.List[int]]:
    """Ports of 127.0.0.1 that are free for TCP and UDP. Start the node that is to listen on them
    in here: they are never let go before it has them, so no other node with Port = 0 gets them.
    Linux lets two sockets with SO_REUSEADDR have one port if at most one of them listens.
    """
    socks = []
    ports: T.List[int] = []
    try:
        while len(ports) < count:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            socks += [tcp, udp]
            tcp.bind(("127.0.0.1", 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError:
                continue
            # Only now: with it, the system could have given us a port that is shared already
            for sock in (tcp, udp):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ports.append(tcp.getsockname()[1])
        yield ports
    finally:
        for sock in socks:
            sock.close()


def node_info(node: Tinc, peer: str) -> T.Tuple[str, int, int]:
    """Return (host, port, status) of peer in node's `dump nodes`, or ("", -1, 0)."""
    out, _ = node.cmd("dump", "nodes")
    match = re.search(
        rf"^{peer} id \S+ at (\S+) port (\S+) .* status ([0-9a-f]+) ", out, re.M
    )
    if not match:
        return "", -1, 0
    port = int(match.group(2)) if match.group(2).isdigit() else -1
    return match.group(1), port, int(match.group(3), 16)


def wait_for(what: str, cond: T.Callable[[], bool], timeout: float = 20) -> None:
    """Wait until cond() is true."""
    log.info("waiting for %s", what)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return
        time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for {what}")


def at(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    node: Tinc,
    peer: Tinc,
    host: T.Optional[str],
    port: int,
    status: int = 0,
    unset: int = 0,
) -> bool:
    """Check that node sees peer at host:port (any host if None),
    with the status bits set and unset."""
    info = node_info(node, peer.name)
    return (
        host in (None, info[0])
        and info[1] == port
        and info[2] & status == status
        and not info[2] & unset
    )


def wait_script(node: Tinc, script: str, timeout: float = 30) -> None:
    """Wait for a script of node to run; never block forever."""
    if node[script].wait(timeout) is None:
        raise RuntimeError(f"timed out waiting for {node}'s {script}")


def read_log(node: Tinc) -> str:
    """Read a node's log file."""
    with open(node.sub("log"), "r", encoding="utf-8", errors="replace") as file:
        return file.read()


# pylint: disable-next=too-many-locals
def check_doubled_levels(node: Tinc, variable: str, one: str, two: str) -> None:
    """The level of "given more than once", for a node that does not run: INFO only where a
    line in conf.d wins over one in tinc.conf, which is normal use. The log file has no
    levels; what `tinc start` passes on from tincd has."""
    files = {
        "tinc.conf": node.sub("tinc.conf"),
        "conf.d": node.sub("conf.d", "own.conf"),
    }
    os.makedirs(node.sub("conf.d"), exist_ok=True)
    with open(files["tinc.conf"], encoding="utf-8") as file:
        before = file.read()
    option = ("-o", f"{variable}={two}")
    one, two = f"{variable} = {one}\n", f"{variable} = {two}\n"
    for conf, conf_d, args, want in (
        (one, two, (), ["INFO"]),
        (one + two, "", (), ["WARNING"]),
        ("", one + two, (), ["WARNING"]),
        (one, one + two, (), ["INFO", "WARNING"]),
        (one, "", option, ["WARNING"]),
        ("", one, option, ["WARNING"]),
        (one, "", (), []),
    ):
        log.info("%s: tinc.conf %r, conf.d %r, %s", variable, conf, conf_d, args)
        for name, text in (("tinc.conf", before + conf), ("conf.d", conf_d)):
            with open(files[name], "w", encoding="utf-8") as file:
                file.write(text)
        err = node.cmd("start", "--logfile", node.sub("log"), *args)[1]
        node.cmd("stop")
        levels = re.findall(rf"(\w+) +{variable} is given more than once: using", err)
        check.equals(want, sorted(levels))


def address_lines(node: Tinc, peer: Tinc) -> T.List[str]:
    """Lines in node's log where it set the UDP address of peer."""
    return re.findall(rf"UDP address of {peer} set to (.*)", read_log(node))


def init(
    ctx: Test, pin: str, a_extra: str = ""
) -> T.Tuple[Tinc, Tinc, T.Optional[Relay]]:
    """Start c, then a connecting to c with hosts/c pinned to pin.
    "relay" in pin is replaced by the port of a new relay to c."""
    c = ctx.node(init=TIMERS)
    c.start()

    a = ctx.node(init=TIMERS + a_extra)
    cmd.exchange(a, c)
    a.cmd("add", "ConnectTo", c.name)

    relay = None
    if "relay" in pin:
        relay = Relay(c.port)
        pin = pin.replace("relay", str(relay.port))

    a.cmd("set", f"{c}.UDPAddress", pin)
    a.add_script(c.script_up)
    a.start()
    wait_script(a, c.script_up)
    return a, c, relay


def ipv4_packet(src: str, dst: str) -> bytes:
    """A minimal IPv4/ICMP echo request."""
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(icmp),
        0,
        0,
        64,
        1,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + icmp
