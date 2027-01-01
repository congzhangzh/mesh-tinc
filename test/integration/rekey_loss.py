#!/usr/bin/env python3
"""Test that renewing the data keys loses no packets.

The key renewal's messages go over TCP (the meta connection), the data over UDP, so the
two overtake each other. a and b send each other packets while both renew their keys:

- TCP slower than UDP: data with the new key arrives before the message that announces
  it, and so much data passes that the messages fall out of the replay window.
- UDP slower than TCP: data with the old key arrives after that message.

Neither may restart the key exchange (with both ends restarting at once, the two requests
cross and there is no key for 10 s or more), nor lose packets that did arrive. And
each renewal must really happen: if its messages are refused as too late, the old keys stay
in use for ever, and no packet is lost either.
"""

import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, drain, field, min_mtu
from testlib.pin import Relay, read_log, stop_on_sigterm, wait_for, wait_script
from testlib.proc import Feature, Tinc
from testlib.slow_tcp import SlowTcp
from testlib.test import Test

stop_on_sigterm()

# A restart is only allowed 10 s after the last key exchange: renew later than that
KEY_EXPIRE = 12
REKEYS = 2
RESTART = "restarting SPTPS"
EXPIRE = "Expiring symmetric keys"
# A key renewal takes three of these from each end: KEX, SIG and ACK
HANDSHAKE = "Sending ANS_KEY to"


def make_node(ctx: Test, sender: Sender, subnet: str) -> Tinc:
    """A node with sender behind its fd device."""
    return ctx.node(init=f"""
        set AutoConnect no
        set LogLevel 4
        set KeyExpire {KEY_EXPIRE}
        set DeviceType fd
        set Device {sender.path}
        add Subnet {subnet}/32
        """)


def lost(src: Tinc, dst: Tinc, start: T.Tuple[int, int]) -> T.Tuple[int, int]:
    """Packets from src that did not reach dst since start, and how many src sent."""
    sent = field(src, dst.name, "tx") - start[0]
    return sent - (field(dst, src.name, "rx") - start[1]), sent


def counters(src: Tinc, dst: Tinc) -> T.Tuple[int, int]:
    """Packets src sent to dst, and those dst got."""
    return field(src, dst.name, "tx"), field(dst, src.name, "rx")


def dropped(*ports: int) -> int:
    """Packets the kernel threw away because the socket on one of these UDP ports was full.
    That happens on a busy machine, whatever the keys are."""
    drops = 0
    with open("/proc/net/udp", "r", encoding="utf-8") as file:
        for line in file.readlines()[1:]:
            cols = line.split()
            if int(cols[1].split(":")[1], 16) in ports:
                drops += int(cols[-1])
    return drops


def run(  # pylint: disable=too-many-locals
    ctx: Test, tcp_delay: float, udp_delay: float, pps: int
) -> None:
    """Data both ways over REKEYS key renewals of each side."""
    to_b = Sender("10.98.1.1", "10.98.2.1")
    to_a = Sender("10.98.2.1", "10.98.1.1")
    senders = (to_b, to_a)
    to_a.paused = True
    for sender in senders:
        threading.Thread(target=drain, args=(sender,), daemon=True).start()
    a, b = make_node(ctx, to_b, "10.98.1.1"), make_node(ctx, to_a, "10.98.2.1")
    cmd.exchange(a, b)
    b.start()
    tcp = SlowTcp(("127.0.0.1", b.port), tcp_delay)
    udp = Relay(b.port, delay=udp_delay)
    try:
        a.cmd("set", f"{b}.Address", f"127.0.0.1 {tcp.port}")
        a.cmd("set", f"{b}.UDPAddress", f"127.0.0.1 {udp.port}")
        a.cmd("add", "ConnectTo", b.name)
        a.add_script(b.script_up)
        a.start()
        wait_script(a, b.script_up)
        wait_for("UDP from a to b", lambda: min_mtu(a, b.name) > 100, 30)
        to_a.paused = False
        wait_for("UDP from b to a", lambda: min_mtu(b, a.name) > 100, 30)

        for sender in senders:
            sender.paused = True
        time.sleep(1)
        start = counters(a, b), counters(b, a)
        ports = [a.port, b.port, udp.port]
        ports += [sock.getsockname()[1] for sock in udp.upstream.values()]
        full = dropped(*ports)
        logs = [read_log(node) for node in (a, b)]
        for sender in senders:
            sender.interval, sender.burst = 0.01, pps // 100
            sender.paused = False
        for node, old in zip((a, b), logs):
            want = old.count(EXPIRE) + REKEYS
            wait_for(
                f"{node}'s key renewals",
                lambda node=node, want=want: read_log(node).count(EXPIRE) >= want,  # type: ignore
                4 * KEY_EXPIRE,
            )
        time.sleep(2)
        for sender in senders:
            sender.paused = True
        time.sleep(1)

        for node, old in zip((a, b), logs):
            new = read_log(node)[len(old) :]
            check.equals(0, new.count(RESTART))
            log.info("%s sent %d handshake records", node, new.count(HANDSHAKE))
            check.greater(new.count(HANDSHAKE), 3 * REKEYS - 1)
        full = dropped(*ports) - full
        log.info("%d packets dropped at a full socket", full)
        for src, dst, begin in ((a, b, start[0]), (b, a, start[1])):
            count, sent = lost(src, dst, begin)
            log.info("%s -> %s: %d of %d packets lost", src, dst, count, sent)
            check.greater(sent, pps)
            assert count <= full + sent // 1000, f"{count} of {sent} packets lost"
    finally:
        for sender in senders:
            sender.stop()
        tcp.stop()
        udp.stop()


with Test("key renewal, TCP slower than UDP") as context:
    # KeyExpire only exists with the legacy protocol
    if Feature.LEGACY_PROTOCOL in context.node().features:
        run(context, tcp_delay=0.25, udp_delay=0, pps=1500)

with Test("key renewal, UDP slower than TCP") as context:
    if Feature.LEGACY_PROTOCOL in context.node().features:
        run(context, tcp_delay=0, udp_delay=0.05, pps=500)
