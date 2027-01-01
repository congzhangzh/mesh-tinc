#!/usr/bin/env python3

"""Test that tincd reads the *.conf files in the conf.d folder."""

import os

from testlib import check
from testlib.log import log
from testlib.proc import Tinc
from testlib.test import Test


def stop(foo: Tinc) -> None:
    """Stop tincd and wait for it to exit."""
    foo.cmd("stop")


def test_conf_d(ctx: Test) -> None:
    """Start with no conf.d, an empty one, a good file, a bad file."""
    foo = ctx.node(init="set DeviceType dummy")
    conf_d = foo.sub("conf.d")

    log.info("no conf.d: starts")
    foo.cmd("start")
    stop(foo)

    log.info("an empty conf.d: starts (it failed with 'Failed to read conf.d')")
    os.mkdir(conf_d)
    foo.cmd("start")
    stop(foo)

    log.info("a good file and a file that does not end in .conf: starts")
    with open(os.path.join(conf_d, "extra.conf"), "w", encoding="utf-8") as file:
        file.write("PingTimeout = 7\n")
    with open(os.path.join(conf_d, "notes.txt"), "w", encoding="utf-8") as file:
        file.write("this line is not a valid option\n")
    foo.cmd("start")
    stop(foo)

    log.info("a bad .conf file: tincd reads it and refuses to start")
    with open(os.path.join(conf_d, "bad.conf"), "w", encoding="utf-8") as file:
        file.write("PingTimeout =\n")  # no value: a parse error, not a warning
    _, err = foo.cmd("start", code=1)
    check.is_in("bad.conf", err)


with Test("conf.d") as context:
    test_conf_d(context)
