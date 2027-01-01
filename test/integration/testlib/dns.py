"""A name server for tests, and a place of our own where the system uses it."""

import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import typing as T
from shutil import which

from .const import EXIT_SKIP
from .log import log
from .own_net import loopback_up
from .pin import read_log
from .proc import Tinc
from .util import append_line

A, AAAA = 1, 28
_MARK = "TINC_TEST_OWN_NAMES"


def _replace(path: str, content: str) -> None:
    """Let this file have another content, for this test only."""
    if not os.path.exists(path):
        return
    fd, own = tempfile.mkstemp()
    with open(fd, "w", encoding="utf-8") as file:
        file.write(content)
    os.chmod(own, 0o644)
    if os.system(f"mount --bind {own} {os.path.realpath(path)}"):
        log.info("cannot replace %s, skipping", path)
        sys.exit(EXIT_SKIP)


def own_names(hosts: str = "") -> None:
    """Run this test again in a network and a file system view of its own (no root needed),
    where 127.0.0.1 is the name server and hosts the content of the hosts file."""
    if _MARK not in os.environ:
        unshare = ["unshare", "-rnm"]
        if not which("unshare") or os.system("unshare -rnm true 2>/dev/null"):
            log.info("no namespaces for users on this system, skipping")
            sys.exit(EXIT_SKIP)
        os.environ[_MARK] = "1"
        os.execvp(unshare[0], [*unshare, sys.executable, *sys.argv])
    loopback_up()
    _replace("/etc/resolv.conf", "nameserver 127.0.0.1\n")
    _replace("/etc/nsswitch.conf", "hosts: files dns\n")
    _replace("/etc/hosts", f"127.0.0.1 localhost\n{hosts}\n")


class Dns:
    """Answers on 127.0.0.1:53. A name it does not know does not exist."""

    def __init__(self) -> None:
        self.names: T.Dict[str, T.List[str]] = {}
        self.delay: T.Dict[str, float] = {}  # seconds
        self.silent: T.Set[str] = set()  # gets no answer at all
        self.held: T.Set[str] = set()  # gets its answer when it is taken out of this
        self.asked: T.List[T.Tuple[float, str]] = []  # A questions only
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 53))
        threading.Thread(target=self._run, daemon=True).start()

    def count(self, name: str) -> int:
        """How often was this name asked?"""
        return sum(1 for _, asked in self.asked if asked == name)

    def _run(self) -> None:
        while True:
            data, peer = self._sock.recvfrom(4096)
            labels, i = [], 12
            while data[i]:
                labels.append(data[i + 1 : i + 1 + data[i]].decode())
                i += data[i] + 1
            name = ".".join(labels).lower()
            kind = struct.unpack("!H", data[i + 1 : i + 3])[0]
            if kind == A:
                self.asked.append((time.monotonic(), name))
            if name in self.silent:
                continue
            args = (data[:2], data[12 : i + 5], name, kind, peer)
            threading.Timer(self.delay.get(name, 0), self._answer, args).start()

    def _answer(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, ident: bytes, question: bytes, name: str, kind: int, peer: T.Any
    ) -> None:
        while name in self.held:
            time.sleep(0.02)
        family = {A: socket.AF_INET, AAAA: socket.AF_INET6}.get(kind)
        records = []
        for address in self.names.get(name, []):
            if family == (socket.AF_INET6 if ":" in address else socket.AF_INET):
                raw = socket.inet_pton(family, address)
                records.append(
                    b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 1, len(raw)) + raw
                )
        flags = 0x8180 if name in self.names else 0x8183
        header = ident + struct.pack("!HHHHH", flags, 1, len(records), 0, 0)
        self._sock.sendto(header + question + b"".join(records), peer)


class Hole:
    """An address that drops every connection attempt: a listening socket whose queue is full."""

    def __init__(self, address: str = "127.0.0.1") -> None:
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.bind((address, 0))
        self._server.listen(0)
        self.address, self.port = self._server.getsockname()
        self._clients = []
        for _ in range(4):
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.setblocking(False)
            client.connect_ex((self.address, self.port))
            self._clients.append(client)
        time.sleep(0.1)

    def __str__(self) -> str:
        return f"{self.address} {self.port}"


# A main loop that waits for an answer stands still for 3 s or more in these tests. On a busy
# machine the question alone can take more than a second.
STANDSTILL = 2.5


class Pulse:
    """Asks tincd something all the time: the longest time it took to answer is how long
    its main loop stood still."""

    def __init__(self, node: Tinc) -> None:
        self.longest = 0.0
        self._node = node
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while self._running:
            begin = time.monotonic()
            self._node.cmd("pid", code=None)
            self.longest = max(self.longest, time.monotonic() - begin)
            time.sleep(0.05)

    def stop(self) -> float:
        """Returns the longest pause in seconds."""
        self._running = False
        self._thread.join()
        log.info("%s: longest pause %.2f s", self._node, self.longest)
        return self.longest


def when(node: Tinc, what: str, timeout: float = 20, skip: int = 0) -> float:
    """The time at which this appears in node's log."""
    log.info("waiting for '%s' in the log of %s", what, node)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if re.search(what, read_log(node)[skip:]):
            return time.monotonic()
        time.sleep(0.02)
    raise RuntimeError(f"timed out waiting for '{what}' in the log of {node}")


def set_addresses(spoke: Tinc, hub: T.Union[Tinc, str], *lines: str) -> None:
    """Let spoke know hub by these Address lines only."""
    spoke.cmd("del", f"{hub}.Address", code=None)
    for line in lines:
        append_line(spoke.sub("hosts", str(hub)), f"Address = {line}")


def start(node: Tinc) -> float:
    """Start node, and return the time."""
    node.cmd("start", "--logfile", node.sub("log"))
    return time.monotonic()


def up(node: Tinc, peer: Tinc, timeout: float = 20, skip: int = 0) -> float:
    """The time at which the connection is up."""
    return when(node, rf"Connection with {peer} \(.*\) activated", timeout, skip)


def dials(node: Tinc, skip: int = 0, peer: str = r"\S+") -> T.List[str]:
    """The addresses that node dialled (for this peer only)."""
    text = read_log(node)[skip:]
    return re.findall(rf"Trying to connect to {peer} \((\S+) port \d+\)", text)
