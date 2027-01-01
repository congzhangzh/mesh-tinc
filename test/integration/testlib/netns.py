"""Networks of their own. Needs root, of a user namespace at least, nsenter and unshare."""

import ctypes
import subprocess as subp
import typing as T
from contextlib import contextmanager

CLONE_NEWNET = 0x40000000
LIBC = ctypes.CDLL(None, use_errno=True)


class Net:
    """A network of its own, as long as its process lives."""

    def __init__(self) -> None:
        # pylint: disable=consider-using-with
        self.keeper = subp.Popen(
            ["unshare", "-n", "sh", "-c", "echo; exec sleep 600"], stdout=subp.PIPE
        )
        assert self.keeper.stdout
        self.keeper.stdout.readline()  # it is in there now
        self.run("ip link set lo up")

    def run(self, *lines: str) -> None:
        """Run these commands in it."""
        for line in lines:
            subp.run(
                ["nsenter", "-t", str(self.keeper.pid), "-n", *line.split()], check=True
            )

    @contextmanager
    def inside(self) -> T.Iterator[None]:
        """What is started or opened meanwhile is in it."""
        with open("/proc/thread-self/ns/net", "rb") as back, open(
            f"/proc/{self.keeper.pid}/ns/net", "rb"
        ) as net:
            assert LIBC.setns(net.fileno(), CLONE_NEWNET) == 0
            try:
                yield
            finally:
                assert LIBC.setns(back.fileno(), CLONE_NEWNET) == 0

    def stop(self) -> None:
        """Its end."""
        self.keeper.kill()
        self.keeper.wait()
