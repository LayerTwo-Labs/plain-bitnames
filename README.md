# BitNames

## Install

Check out the repo with `git clone`, and then

```
git submodule update --init
cargo build
```

## BitName data
Every BitName has a small row that all nodes keep. It has the owner, vault,
friends and status of the name, and hashes of the name and of a payload.
The plaintext name and the payload, with things such as IP addresses, a PayMail
fee and a greeting, aren't in blocks. Nodes send them to each other, and check
them against the hashes. `--node-level` selects which of this data a node keeps.

## Endings
These endings all mean the same BitName, and can be left out: `.p2p`, `.alt`,
`.bit`, `.i2p`, `.ecx`, `.ecash`, `.sat`, `.anarchy` and `.punk`. So
`alice.p2p`, `alice.bit` and `alice` are one name.

Names with an ICANN ending, such as `google.com`, are separate, and the ICANN
Superkey can assign them. The list of ICANN endings in
`res/names/icann_endings.txt` is frozen. Any other ending is just a part of the
name: `alice.bob` is an ordinary name, and isn't `alice`.

Names are in lowercase, and can only have the characters a-z, 0-9 and hyphen,
with at most one dot. A hyphen can't be first, last or next to the dot.
