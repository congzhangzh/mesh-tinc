#!/usr/bin/env python3
"""Test that packets refused by the replay window do not restart the key exchange.

More lost packets in a row than the window holds (128 by default) make the next one look
too far ahead, and a replayed one is refused as well. Both have the right key, so there
is nothing to repair: the data goes on with the same key.
"""

import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.pathorder import Sender, arrives, drain, field, min_mtu
from testlib.pin import Relay, read_log, stop_on_sigterm, wait_for, wait_script
from testlib.proc import Tinc
from testlib.test import Test

stop_on_sigterm()

GAP = 300
RESTART = "restarting SPTPS"
NEW_KEY = "SPTPS key exchange with"
AHEAD = "seqs in the future"
REPLAYED = "late or replayed"


class HoledRelay(Relay):
    """A relay that can lose everything for a while, and send an old datagram again."""

    def __init__(self, target_port: int) -> None:
        self.hole = False
        self.lost = 0
        self.old: T.Optional[T.Tuple[T.Any, bytes, T.Any]] = None
        super().__init__(target_port)

    def _send(self, sock: T.Any, data: bytes, addr: T.Any) -> None:
        if self.hole:
            self.lost += addr == self.target
            return
        if addr == self.target and self.old is None:
            self.old = (sock, data, addr)
        super()._send(sock, data, addr)

    def lose(self, number: int) -> None:
        """Lose the next number datagrams to the target, and what comes back meanwhile."""
        self.lost = 0
        self.hole = True
        wait_for(f"{number} lost datagrams", lambda: self.lost >= number)
        self.hole = False
        log.info("%d datagrams lost", self.lost)

    def replay(self) -> None:
        """Send the first datagram to the target since old was cleared once more."""
        assert self.old
        sock, data, addr = self.old
        sock.sendto(data, addr)


def make_node(ctx: Test, sender: Sender, subnet: str) -> Tinc:
    """A node with sender behind its fd device."""
    return ctx.node(init=f"""
        set AutoConnect no
        set LogLevel 5
        set DeviceType fd
        set Device {sender.path}
        add Subnet {subnet}/32
        """)


def count(node: Tinc, text: str) -> int:
    """How often text is in node's log."""
    return read_log(node).count(text)


def check_session(a: Tinc, b: Tinc, sender: Sender, relay: HoledRelay) -> None:
    """Gaps and a replay, more than 10 s after the key exchange: earlier nothing restarts it."""
    sender.interval, sender.burst = 0.01, 5
    relay.old = None
    time.sleep(12)
    keys = count(b, NEW_KEY)
    check.equals(0, count(b, AHEAD))

    log.info("a gap, then 500 packets/s")
    relay.lose(GAP)
    arrives(a, b, timeout=5, count=500)
    check.greater(count(b, AHEAD), 0)

    log.info("a gap, then 1 packet/s")
    ahead = count(b, AHEAD)
    relay.lose(GAP)
    sender.interval, sender.burst = 1, 1
    arrives(a, b, timeout=15, count=3)
    refused = count(b, AHEAD) - ahead
    log.info("%d packets refused before the window moved on", refused)
    assert 1 <= refused <= 4, refused

    log.info("an old packet once more")
    check.equals(0, count(b, REPLAYED))
    before = field(b, a.name, "rx")
    relay.replay()
    wait_for("the replay to be refused", lambda: count(b, REPLAYED) > 0)
    assert field(b, a.name, "rx") - before <= 2
    time.sleep(2)

    for node in (a, b):
        check.equals(0, count(node, RESTART))
    check.equals(keys, count(b, NEW_KEY))


def test_burst_loss(ctx: Test) -> None:
    """a sends to b through the relay."""
    senders = Sender("10.98.1.1", "10.98.2.1"), Sender("10.98.2.1", "10.98.1.1")
    senders[1].paused = True
    for sender in senders:
        threading.Thread(target=drain, args=(sender,), daemon=True).start()
    a = make_node(ctx, senders[0], "10.98.1.1")
    b = make_node(ctx, senders[1], "10.98.2.1")
    cmd.exchange(a, b)
    b.start()
    relay = HoledRelay(b.port)
    try:
        a.cmd("set", f"{b}.Address", f"127.0.0.1 {b.port}")
        a.cmd("set", f"{b}.UDPAddress", f"127.0.0.1 {relay.port}")
        a.cmd("add", "ConnectTo", b.name)
        a.add_script(b.script_up)
        a.start()
        wait_script(a, b.script_up)
        wait_for("UDP from a to b", lambda: min_mtu(a, b.name) > 100, 30)
        check_session(a, b, senders[0], relay)
    finally:
        for sender in senders:
            sender.stop()
        relay.stop()


with Test("lost and replayed packets do not restart the key exchange") as context:
    test_burst_loss(context)
