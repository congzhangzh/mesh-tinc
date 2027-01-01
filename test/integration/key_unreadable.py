#!/usr/bin/env python3
"""Test that tincd does not start with an Ed25519 key that it cannot use.

It used to go on with the RSA key alone, if there was one: it said "Ready", but nodes that
know its Ed25519 key refused it. If there is no Ed25519 key at all, the RSA key is enough.
"""

import os
import shutil
import typing as T

from testlib import check, util
from testlib.const import RUN_ACCESS_CHECKS
from testlib.feature import Feature
from testlib.log import log
from testlib.proc import Tinc
from testlib.test import Test

KEY = "ed25519_key.priv"
RSA = "rsa_key.priv"
BEGIN, END = (f"-----{word} ED25519 PRIVATE KEY-----" for word in ("BEGIN", "END"))
NO_KEY = "there is no Ed25519 private key in it"
DAMAGED = "the key in it is damaged"
DEAD_LINK = "it is a link to a missing file"
HINT = "Create an Ed25519 key pair"
LEGACY = Feature.LEGACY_PROTOCOL in Tinc().features


def empty(path: str) -> None:
    """There is nothing in the file."""
    util.write_text(path, "")


def not_a_key(path: str) -> None:
    """There is something else in the file."""
    util.write_text(path, "not a key\n")


def cut_short(path: str) -> None:
    """The key has lost its second half."""
    lines = util.read_text(path).splitlines()
    util.write_text(path, "\n".join([lines[0], lines[1][:20], *lines[2:]]))


def not_base64(path: str) -> None:
    """Something else between the right lines."""
    util.write_text(path, f"{BEGIN}\n????\n{END}\n")


def no_access(path: str) -> None:
    """Its owner may not read it either."""
    os.chmod(path, 0)


def a_folder(path: str) -> None:
    """Not a file at all."""
    os.remove(path)
    os.mkdir(path)


def dead_link(path: str) -> None:
    """The key is on a disk that is not there now."""
    os.remove(path)
    os.symlink(path + ".gone", path)


def start(node: Tinc, rsa: bool, starts: bool) -> str:
    """Start node with or without an RSA key; returns its log."""
    if rsa != os.path.exists(node.sub(RSA)):
        assert not rsa, "tinc init made no RSA key"
        os.remove(node.sub(RSA))
    path = node.sub("log")
    util.remove_file(path)
    node.cmd("start", "--logfile", path, code=0 if starts else 1)
    if starts:
        node.cmd("stop")
    text = util.read_text(path)
    log.info("the log: %s", text)
    (check.is_in if starts else check.not_in)("Ready", text)
    return text


def test_bad(ctx: Test, spoil: T.Callable[[str], None], reason: str, rsa: bool) -> None:
    """The file is there, but there is no usable key in it: one line says so."""
    node = ctx.node(init=True)
    spoil(node.sub(KEY))
    text = start(node, rsa, starts=False)
    # A folder also gets the warning about its permissions, whatever they are
    lines = [x for x in text.splitlines() if node.sub(KEY) in x and "Warning:" not in x]
    check.equals(1, len(lines))
    assert lines[0].endswith(f": {reason}"), lines[0]
    check.not_in(HINT, text)


def test_missing(ctx: Test, rsa: bool) -> None:
    """There is no such file: the RSA key is enough, as it always was."""
    node = ctx.node(init=True)
    os.remove(node.sub(KEY))
    text = start(node, rsa, starts=rsa)
    check.is_in("SPTPS disabled" if rsa else "cannot start tinc", text)
    check.is_in(HINT, text)


def test_named(ctx: Test, rsa: bool) -> None:
    """Ed25519PrivateKeyFile names the file: then it has to be there."""
    node = ctx.node(init=True)
    other = node.sub("other.priv")
    shutil.move(node.sub(KEY), other)
    node.cmd("set", "Ed25519PrivateKeyFile", other)
    start(node, rsa, starts=True)
    os.remove(other)
    check.is_in(other, start(node, rsa, starts=False))


def test_not_wanted(ctx: Test) -> None:
    """ExperimentalProtocol = no: the key is not used, so it does not matter."""
    node = ctx.node(init=True)
    util.append_line(node.sub("tinc.conf"), "ExperimentalProtocol = no")
    not_base64(node.sub(KEY))
    start(node, rsa=True, starts=True)


def test_reload(ctx: Test) -> None:
    """The key is spoiled while tincd runs: a reload does not stop it."""
    node = ctx.node(init=True)
    node.cmd("start")
    not_base64(node.sub(KEY))
    node.cmd("reload")
    node.cmd("pid")


BAD: T.List[T.Tuple[T.Callable[[str], None], str]] = [
    (empty, NO_KEY),
    (not_a_key, NO_KEY),
    (cut_short, DAMAGED),
    (not_base64, DAMAGED),
]

if os.name != "nt":
    BAD.append((a_folder, "cannot read from it"))
    BAD.append((dead_link, DEAD_LINK))
    if RUN_ACCESS_CHECKS:
        BAD.append((no_access, os.strerror(13)))

for has_rsa in (False, True) if LEGACY else (False,):
    WITH = "with" if has_rsa else "without"
    for number, (how, why) in enumerate(BAD):
        with Test(f"bad key {number} ({why}) {WITH} an RSA key") as context:
            test_bad(context, how, why, has_rsa)
    with Test(f"no key file {WITH} an RSA key") as context:
        test_missing(context, has_rsa)
    with Test(f"Ed25519PrivateKeyFile {WITH} an RSA key") as context:
        test_named(context, has_rsa)

if LEGACY:
    with Test("ExperimentalProtocol = no") as context:
        test_not_wanted(context)

with Test("a reload") as context:
    test_reload(context)
