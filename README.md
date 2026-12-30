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
