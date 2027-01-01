#!/usr/bin/env python3
"""Test that `tinc info` tells how much of the data between two neighbours gets lost by UDP.

A wire between them loses a known share of what goes one way. Both ends must come to that share:
the one that sends learns it from the answers to its probes, the other one from the probes.

- Data that a relay passes on to the neighbour counts as its own does.
- Packets that somebody repeats do not count: they would hide the loss.
- It works at an end that does not believe the other one's address, because its order is TCP first.
- What the neighbour only passes on is not counted: nobody there can check it.
"""

import re
import socket
import threading
import time
import typing as T

from testlib import check, cmd
from testlib.log import log
from testlib.lossywire import LossyWire
from testlib.pathorder import Sender, arrives, black_hole, drain, field, udp_confirmed
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases_together

stop_on_sigterm()

INIT = """
    set AutoConnect no
    set LogLevel 5
    set UDPDiscoveryKeepaliveInterval 2
    set Address 127.0.0.1
"""
SIZE = 300
READY = 60
Result = T.Tuple[float, int]


def lost(node: Tinc, peer: Tinc) -> T.Dict[str, T.Optional[Result]]:
    """What `tinc info peer` says on node: the percentage and the number of packets, to and from it."""
    out, _ = node.cmd("info", peer.name)
    line = re.search(r"^Lost, udp[46]:\s+to it (.*), from it (.*)$", out, re.M)
    results: T.Dict[str, T.Optional[Result]] = {}
    for way, text in zip(("to", "from"), line.groups() if line else ("", "")):
        match = re.match(r"([\d.]+) % of (\d+) \(\d+ s ago\)", text)
        results[way] = (float(match[1]), int(match[2])) if match else None
    return results


def pair_lost(node: Tinc, peer: Tinc) -> T.Tuple[str, str]:
    """The same for all data of node for peer, over whatever way: the way, and what is said about it."""
    out, _ = node.cmd("info", peer.name)
    line = re.search(r"^Lost, all our data, now by (\w+ over \w+): (.*)$", out, re.M)
    return (line[1], line[2]) if line else ("", "")


def pair_result(node: Tinc, peer: Tinc) -> T.Optional[Result]:
    """The percentage and the number of packets."""
    match = re.match(r"to it ([\d.]+) % of (\d+) ", pair_lost(node, peer)[1])
    return (float(match[1]), int(match[2])) if match else None


class Net:
    """a - r - b, or only a - b. a sends b packets, and the last hop goes over the wire."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        ctx: Test,
        relay: bool,
        share: float,
        copies: int = 0,
        b_extra: str = "",
        a_extra: str = "",
        host: str = "127.0.0.1",
    ) -> None:
        self.holes: T.List[socket.socket] = []
        self.sender = Sender("10.98.1.1", "10.98.2.1", SIZE)
        self.sender.paused = True
        self.sender.interval = 0.02
        threading.Thread(target=drain, args=(self.sender,), daemon=True).start()
        self.a = ctx.node(
            init=INIT
            + f"set DeviceType fd\nset Device {self.sender.path}\nadd Subnet 10.98.1.1/32\n"
            + a_extra
        )
        self.b = ctx.node(
            init=INIT + "set DeviceType dummy\nadd Subnet 10.98.2.1/32\n" + b_extra
        )
        self.last = ctx.node(init=INIT + "set DeviceType dummy\n") if relay else self.a
        self.b.start()
        cmd.exchange(self.last, self.b)
        self.share = share
        self.family = 6 if ":" in host else 4
        self.wire = LossyWire(self.b.port, 0, copies, host)
        self.last.cmd("set", f"{self.b}.UDPAddress", f"{host} {self.wire.port}")
        self.last.cmd("add", "ConnectTo", self.b.name)
        self.last.start()
        if relay:
            for node in (self.last, self.b):
                cmd.exchange(node, self.a)
            black_hole(self.a, self.b, self.holes)
            black_hole(self.b, self.a, self.holes)
            self.a.cmd("add", "ConnectTo", self.last.name)
            self.a.start()

    def run(self) -> None:
        """a sends. From the moment that UDP works the wire loses packets."""
        wait_for("a reaches b", lambda: field(self.a, self.b.name, "status") & 0x10 > 0)
        self.sender.paused = False
        arrives(self.a, self.b)
        wait_for("UDP", lambda: udp_confirmed(self.last, self.b.name))
        self.wire.share = self.share
        self.wire.data = self.wire.lost = 0

    def __enter__(self) -> "Net":
        return self

    def __exit__(self, *_: T.Any) -> None:
        self.sender.stop()
        self.wire.stop()
        for hole in self.holes:
            hole.close()


def both_know(net: Net) -> None:
    """The one before the wire and b both have a result, and it is what the wire did."""
    log.info("waiting for results of both ends")
    wait_for("the sender's result", lambda: lost(net.last, net.b)["to"], READY)
    wait_for("the receiver's result", lambda: lost(net.b, net.last)["from"], READY)
    wait_for("the pair's result", lambda: pair_result(net.a, net.b), READY)
    check.equals(
        f"udp{net.family} over {net.last if net.last != net.a else net.b}",
        pair_lost(net.a, net.b)[0],
    )
    truth = 100 * net.wire.lost / net.wire.data
    for name, result in (
        ("sender", lost(net.last, net.b)["to"]),
        ("receiver", lost(net.b, net.last)["from"]),
        ("origin", pair_result(net.a, net.b)),
    ):
        assert result
        log.info(
            "%s says %.1f %% of %d, the wire lost %.1f %% of %d",
            name,
            *result,
            truth,
            net.wire.data,
        )
        check.greater(result[1], 199)
        check.greater(5, abs(result[0] - truth))
    check.equals(0, read_log(net.b).count("restarting SPTPS"))


def test_direct(ctx: Test, share: float, copies: int, host: str = "127.0.0.1") -> None:
    """Two neighbours, a's own data."""
    with Net(ctx, False, share, copies, host=host) as net:
        net.run()
        both_know(net)


def test_relay(ctx: Test, b_extra: str) -> None:
    """r passes on a's data to b, over the wire. The hop from a to r has none for r itself."""
    with Net(ctx, True, 0.2, b_extra=b_extra) as net:
        net.run()
        if not b_extra:
            wait_for("b believes r", lambda: udp_confirmed(net.b, net.last.name))
        both_know(net)
        check.equals(not b_extra, udp_confirmed(net.b, net.last.name))
        check.equals(None, lost(net.a, net.last)["to"])
        check.equals(None, lost(net.last, net.a)["from"])


def test_change(ctx: Test) -> None:
    """A fifth gets lost by UDP. In the middle of a measurement the data goes over to TCP."""
    with Net(ctx, False, 0.2) as net:
        net.run()
        time.sleep(20)
        check.equals(None, pair_result(net.a, net.b))
        before = net.wire.lost
        check.greater(before, 100)
        net.a.cmd("set", f"{net.b}.DataOverTCP", "yes")
        net.a.cmd("reload")
        wait_for("TCP", lambda: pair_lost(net.a, net.b)[0] == f"tcp over {net.b}")
        wait_for("its result", lambda: pair_result(net.a, net.b), READY)
        result = pair_result(net.a, net.b)
        log.info("%d were lost by UDP before, the result is %s", before, result)
        assert result
        check.equals(0.0, result[0])


def test_round_trip(ctx: Test, there: float, back: float) -> None:
    """No probe measures the way over r. a knows it from its own data and what b tells about it."""
    with Net(ctx, True, 0) as net:
        net.run()
        net.wire.delay = [there / 1000, back / 1000]
        time.sleep(5)

        def measured() -> T.Optional[int]:
            match = re.search(r"round trip (\d+) ms", pair_lost(net.a, net.b)[1])
            return int(match[1]) if match else None

        # Until the counts from before the delay are no longer in the median
        wait_for(
            "the round trip time",
            lambda: 0 <= (measured() or 0) - there - back <= 25 + (there + back) / 10,
            READY,
        )
        log.info("%s ms of %d there and %d back", measured(), there, back)


def test_silence(ctx: Test) -> None:
    """Probes are answered, but no data arrives, so b tells nothing. That is not "not known yet"."""
    with Net(ctx, True, 0) as net:
        net.run()
        net.wire.no_data = True
        begin = time.monotonic()
        # b's data goes on as before, so only the counts are missing: eight of them, 10 s each
        wait_for("silence", lambda: "not tell" in pair_lost(net.a, net.b)[1], 110)
        check.greater(time.monotonic() - begin, 70)
        log.info("noticed after %d s", time.monotonic() - begin)
        net.wire.no_data = False
        wait_for("a result", lambda: pair_result(net.a, net.b), READY)


def test_new_keys(ctx: Test) -> None:
    """The keys are renewed again and again: the numbers go on, and so does the count."""
    with Net(ctx, False, 0.2, a_extra="set KeyExpire 5\n") as net:
        net.run()
        both_know(net)


run_cases_together(
    {
        "nothing gets lost": lambda ctx: test_direct(ctx, 0, 0),
        "a fifth gets lost, the rest arrives twice": lambda ctx: test_direct(
            ctx, 0.2, 1
        ),
        "a fifth gets lost by IPv6": lambda ctx: test_direct(ctx, 0.2, 0, "::1"),
        "the way changes": test_change,
        "nothing arrives": test_silence,
        "5 ms there": lambda ctx: test_round_trip(ctx, 5, 0),
        "80 ms there": lambda ctx: test_round_trip(ctx, 80, 0),
        "1500 ms there": lambda ctx: test_round_trip(ctx, 1500, 0),
        "80 ms back": lambda ctx: test_round_trip(ctx, 0, 80),
        "new keys every five seconds": test_new_keys,
        "a relay's last hop": lambda ctx: test_relay(ctx, ""),
        "a relay whose address the target does not believe": lambda ctx: test_relay(
            ctx, "set PathOrder tcp4,udp4\n"
        ),
    }
)
