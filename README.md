# mesh-tinc

**Light, fast mesh: all your computers as one home network, for you and your AI.**

mesh-tinc is the engine. The rest of the mesh, how to start, and a trial on one computer are in one other place:
**<https://github.com/congzhangzh/mesh-release-kit>**

A hobby project by one person: no promise of support. Linux is what is tested most.

## What it is

tinc is the work of Ivo Timmermans, Guus Sliepen and many others ([AUTHORS](AUTHORS), [the official README](README.tinc.md)).
This is their source with their whole history, and our changes in one commit on top. **Faults you find here are ours until proven
otherwise: report them in this project, not to tinc's authors.**

**It does not talk to the original tinc 1.1.** Its encrypted protocol has another version number, because the cipher is agreed
on at the start. Every computer of a mesh runs mesh-tinc.

What is different, in short (every option is described in [doc/tinc.texi](doc/tinc.texi)):

| What you get | Options |
|---|---|
| AES-256-GCM beside ChaCha20-Poly1305, fast on computers with AES in hardware (Guus Sliepen's work, not yet in the official 1.1) | `CipherSuites`, `PreferredCipherSuite` |
| The data takes the first way of a list that works: UDP or TCP, over IPv6 or IPv4; it leaves a dead way and comes back later | `PathOrder` |
| A way that loses too much is left for another one | `UDPLossLimit` |
| Two computers can find a direct TCP way through many home routers, where UDP does not get through. Off by default, experimental | `TCPHolePunch`, `DirectPath` |
| Passing on over another of your computers, which cannot read the sealed data, works without any option; with this one the data also takes that way when the direct one loses packets or is much slower. Off by default, experimental | `UDPRelay` |
| A change of the network is noticed at once on Linux; a neighbour that fell silent is dialled again | `NeighbourLink` |
| Fixed addresses and rules for single pairs of computers | `UDPAddress`, `UDPPull`, `UDPPassive`, `TCPPull`, `TCPPassive`, `UDPKeepalive`, `DataOverTCP` |

Nobody but the author has examined these changes for security.

## Get it

For Linux on x86_64, ready built:

```bash
uv tool install mesh-tinc        # or: pipx install mesh-tinc
mesh-tinc unpack                 # puts tincd and tinc where mesh-controller looks for them; starts nothing
```

mesh-controller then installs them on your computers. To build them yourself, see [INSTALL.md](INSTALL.md), or
`mesh-controller/tools/build-dist.sh` of mesh-release-kit, which builds programs that run on any Linux.

## Licence

GPL, version 2 or later, with tinc's exception for OpenSSL ([COPYING](COPYING), [COPYING.README](COPYING.README)).
