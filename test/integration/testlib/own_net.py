"""As root on Linux every test gets a network of its own: some change addresses, routes or the firewall of the loopback."""

import ctypes
import fcntl
import os
import socket
import struct

MARK = "TINC_TEST_OWN_NET"  # the scripts that tincd starts, and the cases of one test, stay in the test's network
CLONE_NEWNET = 0x40000000


def loopback_up() -> None:
    """ip link set lo up"""
    siocsifflags, iff_up = 0x8914, 1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock, siocsifflags, struct.pack("16sH22x", b"lo", iff_up))


def own_net() -> None:
    """Without the right to make one (a container without SYS_ADMIN) the test stays where it is."""
    if os.geteuid() != 0 or MARK in os.environ:
        return
    if ctypes.CDLL(None, use_errno=True).unshare(CLONE_NEWNET) == 0:
        os.environ[MARK] = "1"
        loopback_up()
