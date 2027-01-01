"""Test context that wraps Tinc instances and terminates them on exit."""

import os
import subprocess as subp
import sys
import typing as T

from .log import log
from .proc import Tinc


class Test:
    """Test context. Allows you to obtain Tinc instances which are automatically
    stopped (and killed if necessary) at __exit__. Should be wrapped in `with`
    statements (like the built-in `open`). Should be used sparingly (as it usually
    happens, thanks to Windows: service registration and removal is quite slow,
    which makes tests take a long time to run, especially on modest CI VMs).
    """

    name: str
    _nodes: T.List[Tinc]

    def __init__(self, name: str) -> None:
        self._nodes = []
        self.name = name

    def node(
        self, addr: str = "", init: T.Union[str, bool] = "", name: str = ""
    ) -> Tinc:
        """Create a Tinc instance and remember it for termination on exit."""
        node = Tinc(name=name, addr=addr)
        self._nodes.append(node)
        if init:
            if isinstance(init, bool):
                init = ""
            stdin = f"""
                init {node}
                set Port 0
                set Address localhost
                set DeviceType dummy
                {init}
            """
            node.cmd(stdin=stdin)
        return node

    def __str__(self) -> str:
        return self.name

    def __enter__(self) -> "Test":
        log.info("RUNNING TEST: %s", self.name)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        for node in self._nodes:
            node.cleanup()
        log.info("FINISHED TEST: %s", self.name)


def run_cases_together(cases: T.Dict[str, T.Callable[[Test], None]]) -> None:
    """The same at the same time, each in a process of its own: for cases that wait most of their time."""
    if len(sys.argv) > 1:
        run_cases(cases)
        return
    running = {}
    for i, name in enumerate(cases):
        env = {**os.environ, "TEST_NAME": f"{os.environ['TEST_NAME']}.{i}"}
        # pylint: disable=consider-using-with
        running[name] = subp.Popen([sys.executable, sys.argv[0], f"={name}"], env=env)
    failed = [name for name, process in running.items() if process.wait() != 0]
    if failed:
        raise RuntimeError(f"failed: {', '.join(failed)}")


def run_cases(cases: T.Dict[str, T.Callable[[Test], None]]) -> None:
    """Run these test cases; with arguments, only those whose name contains one of them, or is it (=name)."""
    for name, case in cases.items():
        if len(sys.argv) == 1 or any(
            arg in (f"={name}", "") or arg in name for arg in sys.argv[1:]
        ):
            with Test(name) as context:
                case(context)
