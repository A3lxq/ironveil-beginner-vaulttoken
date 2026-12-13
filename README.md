# Ironveil Systems -- VaultToken

![banner](banner.jpeg)

**Difficulty: Beginner tier.** The second box of **Ironveil Systems**, a
new 8-tier reverse-engineering/cryptography game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service ("VaultToken") that encrypts session
tokens with real AES, in ECB mode -- reverse-engineer the stripped
binary to confirm the cipher mode, then exploit ECB's block-independence
to forge an admin token via a classic cut-and-paste attack, without
ever recovering the key. The forged token leaks a credential, used for
an SSH foothold and a sudo/GTFOBins (`python3`) privilege escalation.
10 real flags, no decoys.

> "No signature across the blocks. No chaining between them. Whoever
> built this trusted that nobody would ever register a username that
> meant something else once it ended up somewhere else." — see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/vaulttokend.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-beginner-vaulttoken/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-beginner-vaulttoken:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7422:7422 -p 22:22 \
    ctf-boxes/ironveil-beginner-vaulttoken:latest
```

You'll need a disassembler (Ghidra, radare2) or just `objdump`/`strings`
to confirm the cipher mode, plus a way to speak the raw TCP protocol
(`nc`, or a short Python script) to register accounts and splice token
bytes -- nothing more advanced is required yet.

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
