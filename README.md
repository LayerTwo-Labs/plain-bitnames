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
`alice.p2p`, `alice.bit` and `alice` are one name. Names are in lowercase, and
can only have the characters a-z, 0-9 and hyphen. They can't start or end with a
hyphen.

Names with an ICANN ending, such as `google.com`, are separate. The list of
ICANN endings in `res/names/icann_endings.txt` is frozen. No other dots are
allowed, so `google.com.p2p` and `www.google.com` are not valid names.
