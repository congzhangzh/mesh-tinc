"""mesh-tinc unpack: put the built tincd and tinc into mesh-controller's data folder. It starts nothing and changes no system file."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from importlib import metadata

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")


def dist_root() -> str:
    """Where mesh-controller looks: TFAM_DIST, or dist in its data folder."""
    if os.environ.get("TFAM_DIST"):
        return os.environ["TFAM_DIST"]
    data = os.environ.get("XDG_DATA_HOME", "")
    if not os.path.isabs(data):
        data = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(data, "mesh-controller", "dist")


def unpack(root: str, version: str) -> str:
    """Copy the programs of this version to <root>/<version>; what is there already stays as it is."""
    target = os.path.join(root, version)
    if os.path.exists(target):
        return f"already there: {target}"
    os.makedirs(root, mode=0o700, exist_ok=True)
    stage = tempfile.mkdtemp(prefix=f".{version}.", dir=root)
    try:
        for plat in sorted(os.listdir(HERE)):
            shutil.copytree(os.path.join(HERE, plat), os.path.join(stage, plat))
            for program in ("tincd", "tinc"):
                os.chmod(os.path.join(stage, plat, program), 0o755)
        os.chmod(stage, 0o755)
        os.rename(stage, target)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return f"unpacked: {target}"


def main() -> int:
    version = metadata.version("mesh-tinc")
    ap = argparse.ArgumentParser(prog="mesh-tinc", description=__doc__)
    ap.add_argument("--version", action="version", version=f"mesh-tinc {version}")
    ap.add_argument("action", choices=["unpack"])
    ap.parse_args()
    try:
        print(unpack(dist_root(), version))
    except OSError as e:
        print(f"mesh-tinc: {e}", file=sys.stderr)
        return 1
    return 0
