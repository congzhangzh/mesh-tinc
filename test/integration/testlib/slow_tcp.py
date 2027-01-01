"""A TCP relay that holds everything back for a while: a meta connection slower than UDP."""

import collections
import select
import socket
import threading
import time
import typing as T

from .log import log


class SlowTcp:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """Forwards connections to 127.0.0.1:port to target, each byte delay seconds late,
    both ways. UDP to the same port is not its business."""

    def __init__(self, target: T.Tuple[str, int], delay: float) -> None:
        self.target = target
        self.delay = delay
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self.peer: T.Dict[socket.socket, socket.socket] = {}
        self.queue: T.Deque[T.Tuple[float, socket.socket, bytes]] = collections.deque()
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        log.info("slow TCP 127.0.0.1:%d -> %s:%d, %.3f s", self.port, *target, delay)

    def _drop(self, sock: socket.socket) -> None:
        other = self.peer.pop(sock, None)
        sock.close()
        if other:
            self.peer.pop(other, None)
            other.close()

    def _accept(self) -> None:
        client, _ = self.listener.accept()
        try:
            server = socket.create_connection(self.target, timeout=5)
        except OSError:
            client.close()
            return
        for sock in (client, server):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.peer[client] = server
        self.peer[server] = client

    def _deliver(self) -> None:
        while self.queue and self.queue[0][0] <= time.monotonic():
            _, dst, data = self.queue.popleft()
            if dst not in self.peer:
                continue
            try:
                dst.sendall(data)
            except OSError:
                self._drop(dst)

    def _run(self) -> None:
        while self._running:
            self._deliver()
            ready, _, _ = select.select([self.listener, *self.peer], [], [], 0.002)
            for sock in ready:
                if sock is self.listener:
                    self._accept()
                elif sock in self.peer:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        data = b""
                    if data:
                        due = time.monotonic() + self.delay
                        self.queue.append((due, self.peer[sock], data))
                    else:
                        self._drop(sock)

    def stop(self) -> None:
        """Stop forwarding and close every socket."""
        self._running = False
        self._thread.join()
        for sock in (self.listener, *self.peer):
            sock.close()
