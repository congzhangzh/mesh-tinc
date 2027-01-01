# mesh-tinc

The engine of a light, fast mesh of your own computers: `tincd` and `tinc`, built for Linux on x86_64, with no libraries needed.
It is a changed version of [tinc](https://www.tinc-vpn.org) 1.1, not the official one, and does not talk to the original tinc 1.1.

```bash
uv tool install mesh-controller
uv tool install mesh-tinc
mesh-tinc unpack      # puts the two programs where mesh-controller looks for them; starts nothing
```

mesh-controller then installs them on your computers. Source, documentation and questions:
<https://github.com/congzhangzh/mesh-tinc>, the tag with this version's number. Licence: GPL, version 2 or later; the libraries
inside and their licences: `THIRD-PARTY.txt` in the package.
