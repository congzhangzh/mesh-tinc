#!/usr/bin/env python3
"""Test the whole environment of a script, and what tincd says about one that fails.

A script gets the environment of tincd with tinc's own variables added; one that tincd
inherited under the same name is replaced, not doubled. tincd used to put these variables in
its own environment and take them out again; now it passes them on, because a thread that
looks up names may read the environment at any time. The script must not see a difference.
"""

import os
import typing as T

from testlib import check, util
from testlib.pin import read_log, stop_on_sigterm, wait_for
from testlib.proc import Tinc
from testlib.test import Test, run_cases

stop_on_sigterm()

INHERITED = {
    "PATH": os.environ["PATH"],
    "NAME": "inherited",  # tinc has its own
    "SUBNET": "inherited",  # not for tinc-up
    "NAMES": "inherited",  # only starts like one of tinc's
    "EMPTY": "",
    "WITH_EQUALS": "a=b=c",
}
# Set by sh itself, and by tinc start for tincd (a file descriptor)
NOT_COMPARED = ("_", "PWD", "OLDPWD", "SHLVL", "TINC_UMBILICAL")


def write_script(node: Tinc, name: str, text: str) -> None:
    """A shell script, as simple as possible."""
    path = node.sub(name)
    util.write_text(path, f"#!/bin/sh\n{text}\n")
    os.chmod(path, 0o755)


def start_clean(node: Tinc) -> None:
    """Start tincd with nothing but INHERITED in its environment."""
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(INHERITED)
        node.cmd("start", "--logfile", node.sub("log"))
    finally:
        os.environ.clear()
        os.environ.update(saved)


def read_env(node: Tinc, name: str) -> T.List[str]:
    """What `env -0` wrote to this file, sorted, without those of NOT_COMPARED."""
    lines = util.read_text(node.sub(name)).split("\0")
    return sorted(x for x in lines if x and x.split("=")[0] not in NOT_COMPARED)


def test_environment(ctx: Test) -> None:
    """tinc-up and subnet-up, which has more variables, and the last one after it."""
    node = ctx.node(init="set LogLevel 5\nadd Subnet 10.0.0.1")
    for name in "tinc-up", "subnet-up", "tinc-down":
        write_script(node, name, f"env -0 > '{node.sub(name)}.env'")
    start_clean(node)
    node.cmd("stop")

    own = {
        "NETNAME": node.name,
        "NAME": node.name,
        "DEVICE": "dummy",
        "INTERFACE": "dummy",
        "DEBUG": "5",
    }
    want = sorted(f"{key}={val}" for key, val in {**INHERITED, **own}.items())
    check.equals(want, read_env(node, "tinc-up.env"))

    got = read_env(node, "subnet-up.env")
    check.is_in("SUBNET=10.0.0.1", got)
    check.is_in(f"NODE={node.name}", got)
    check.not_in("SUBNET=inherited", got)
    check.equals(len(got), len({x.split("=")[0] for x in got}))


def test_failure(ctx: Test) -> None:
    """The lines in the log about a script that fails."""
    node = ctx.node(init="set LogLevel 5")
    write_script(node, "tinc-up", "exit 42")
    write_script(node, "tinc-down", "kill -TERM $$")
    start_clean(node)
    wait_for("the failed script", lambda: "non-zero status 42" in read_log(node))
    node.cmd("stop")
    check.is_in("Script tinc-up exited with non-zero status 42", read_log(node))
    check.is_in("Script tinc-down ", read_log(node))


CASES: T.Dict[str, T.Callable[[Test], None]] = {
    "the environment of a script": test_environment,
    "a script that fails": test_failure,
}

run_cases(CASES)
