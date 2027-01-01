"""Packet captures on the loopback interface, for the PathOrder tests.

A capture needs root: run the test in a user and network namespace of its own
(`unshare -rn`, then `ip link set lo up`), where the test is root and the loopback
carries only its own traffic. Without root, or without tcpdump, a Capture counts
nothing and says so; the tests then rely on tincd's own state and logs.
"""

import os
import shutil
import signal
import subprocess as subp
import tempfile
import time
import typing as T

from .log import log


def can_capture() -> bool:
    """Root (a namespace of the test's own will do) and tcpdump."""
    return os.geteuid() == 0 and shutil.which("tcpdump") is not None


class Capture:
    """tcpdump on lo with a filter, from start to count()."""

    def __init__(self, bpf: str) -> None:
        self.bpf = bpf
        self.proc: T.Optional[subp.Popen] = None
        self.path = ""
        if not can_capture():
            log.info("no capture of '%s': not root or no tcpdump", bpf)
            return
        fd, self.path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        # -Z root: in a user namespace the tcpdump user does not exist
        cmd = ["tcpdump", "-i", "lo", "-n", "-U", "-Z", "root", "-w", self.path, bpf]
        # pylint: disable=consider-using-with  # it runs until count() stops it
        self.proc = subp.Popen(cmd, stdout=subp.DEVNULL, stderr=subp.DEVNULL)
        time.sleep(1)  # tcpdump opens the interface

    @property
    def active(self) -> bool:
        """The capture runs."""
        return self.proc is not None

    def count(self, read_filter: str = "") -> int:
        """Stop the capture and return the number of packets (those read_filter matches,
        if given), -1 without a capture."""
        self.stop()
        return self.read(read_filter)

    def stop(self) -> None:
        """Stop the capture (read() may then be called with several filters)."""
        if not self.proc or self.proc.returncode is not None:
            return
        time.sleep(0.5)
        self.proc.send_signal(signal.SIGINT)
        self.proc.wait(10)

    def read(self, read_filter: str = "") -> int:
        """The number of captured packets read_filter matches (all if ""), -1 without a capture."""
        if not self.proc:
            return -1
        self.stop()
        out = subp.run(
            ["tcpdump", "-n", "-Z", "root", "-r", self.path]
            + ([read_filter] if read_filter else []),
            stdout=subp.PIPE,
            stderr=subp.DEVNULL,
            encoding="utf-8",
            errors="replace",
            check=False,
        ).stdout
        lines = [line for line in out.splitlines() if line.strip()]
        log.info(
            "capture '%s' %s: %d packets (%s)",
            self.bpf,
            read_filter,
            len(lines),
            self.path,
        )
        for line in lines[:10]:
            log.info("  %s", line)
        return len(lines)
