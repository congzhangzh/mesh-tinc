"""The wheel holds static programs for one system: say so in its name, or pip would offer it to every other one too."""
import os

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class Hook(BuildHookInterface):
    def initialize(self, version, build_data):
        for program in ("tincd", "tinc"):
            if not os.path.isfile(os.path.join(self.root, "src/mesh_tinc/dist/linux-x86_64", program)):
                raise FileNotFoundError(f"no {program} in src/mesh_tinc/dist: run build-static.sh first")
        build_data["pure_python"] = False
        build_data["tag"] = "py3-none-manylinux2014_x86_64.musllinux_1_1_x86_64"
