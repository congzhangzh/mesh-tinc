"""Testing library with a few helper classes and functions for use in tinc integration tests."""

import sys

assert sys.version_info >= (3, 6)

if sys.platform == "linux":
    from .own_net import own_net

    own_net()
