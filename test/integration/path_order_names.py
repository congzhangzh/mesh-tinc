#!/usr/bin/env python3
"""Test the UDP guesses of PathOrder with a name that is answered late.

a knows b at 127.0.0.1 and by a name, which is the only way to learn b's IPv6 address. The
default order starts with udp6. When a first wants to try that, the name is not answered
yet. Looking it up used to stop the main loop; without an address the next try would be 60
seconds later. Now the main loop goes on, and udp6 is tried as soon as the answer is there.
"""

import time

from testlib import check, dns
from testlib.log import log
from testlib.pathorder import INIT_ORDER, pair, path_in_use
from testlib.pin import stop_on_sigterm, wait_for, wait_script
from testlib.test import Test

stop_on_sigterm()
dns.own_names()
server = dns.Dns()
server.names = {"six.test": ["::1"]}
server.delay = {"six.test": 4}

with Test("a name that is answered late") as context:
    a, b, sender = pair(context, v6=False, init=INIT_ORDER)
    try:
        a.cmd("add", f"{b}.Address", "six.test")
        a.start()
        wait_script(a, b.script_up)
        start = time.monotonic()
        pulse = dns.Pulse(a)
        wait_for("a's data to b on udp4", lambda: path_in_use(a, b.name) == "udp4")
        wait_for("a's data to b on udp6", lambda: path_in_use(a, b.name) == "udp6", 15)
        log.info("data on udp6 after %.1f s", time.monotonic() - start)
        check.greater(1, pulse.stop())
    finally:
        sender.stop()
