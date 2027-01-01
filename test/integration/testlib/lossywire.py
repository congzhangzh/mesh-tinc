"""A way between two nodes on one host that loses packets, or is slow."""

import queue
import random
import socket
import threading
import time
import typing as T

SIZE = 300  # of the data in the tests
DATA_SIZE = range(SIZE + 10, SIZE + 60)  # sealed


class LossyWire:  # pylint: disable=too-many-instance-attributes
    """One end reaches the other one at port. What it sends there gets lost by share, and what
    is not lost arrives copies times more. The way back is good. strict: it is open only for what
    comes from that port, as a firewall would do it; the others are strays."""

    def __init__(self, target: int, share: float, copies: int, host: str) -> None:
        self.front, self.back = (
            socket.socket(
                socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM
            )
            for _ in range(2)
        )
        for sock in (self.front, self.back):
            sock.bind((host, 0))
        self.port = int(self.front.getsockname()[1])
        self.target = (host, target)
        self.sender: T.Any = None
        self.strict = False
        self.returned = self.strays = 0
        self.share, self.copies = share, copies
        self.delay = [0.0, 0.0]  # seconds, there and back
        self.data_size: T.Container[int] = DATA_SIZE
        self.no_data = False  # what has another size, as probes do, gets through
        self.dice = random.Random(4)
        self.data = self.lost = 0
        self.queue: T.List[T.Any] = [queue.Queue(), queue.Queue()]
        for run in (
            self._there,
            self._back,
            lambda: self._deliver(0),
            lambda: self._deliver(1),
        ):
            threading.Thread(target=run, daemon=True).start()

    def _there(self) -> None:
        try:
            while True:
                packet, self.sender = self.front.recvfrom(65536)
                drop = self.dice.random() < self.share or (
                    self.no_data and len(packet) in self.data_size
                )
                if len(packet) > SIZE:
                    self.data += 1
                    self.lost += drop
                for _ in range(0 if drop else 1 + self.copies):
                    self._later(0, self.back, packet, self.target)
        except OSError:
            return

    def _later(self, way: int, sock: socket.socket, packet: bytes, to: T.Any) -> None:
        if not self.delay[way]:
            sock.sendto(packet, to)
            return
        self.queue[way].put((time.monotonic() + self.delay[way], sock, packet, to))

    def _deliver(self, way: int) -> None:
        while True:
            due, sock, packet, to = self.queue[way].get()
            time.sleep(max(0, due - time.monotonic()))
            try:
                sock.sendto(packet, to)
            except OSError:
                return

    def _back(self) -> None:
        try:
            while True:
                packet, source = self.back.recvfrom(65536)
                if not source:  # stopped
                    return
                if self.strict and source[:2] != self.target:
                    self.strays += 1
                elif self.sender:
                    self.returned += 1
                    self._later(1, self.front, packet, self.sender)
        except OSError:
            return

    def stop(self) -> None:
        """Close it: that ends the threads."""
        for sock in (self.front, self.back):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
