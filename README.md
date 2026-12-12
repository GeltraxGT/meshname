# MeshName

**Names without a registry.** A new naming protocol to replace DNS
thinking: a name is derived from its owner's public key, records are
signed by that key, and they spread node to node by gossip. No registrar,
no root zone, no one to ask permission — and no single server whose
failure or capture takes your name away.

Crazy Concepts **"Future Stack"** · simulation-scale prototype, honestly
labelled · [protocol spec](SPEC.md) · [live demo](https://geltraxgt.github.io/meshname/)

![Gossip spreading a signed record across 60 nodes](docs/screenshots/gossip-spread.gif)

## The idea in 30 seconds

DNS rents you a word and trusts a hierarchy to resolve it. MeshName
inverts both halves:

- **Self-certifying names** — `name = "m" + base32(SHA-256(public_key)) + ".mesh"`.
  Owning the key *is* owning the name. Anyone can verify a record's key
  really owns its name, with no registry lookup.
- **Signed records** — endpoints, sequence number and TTL, signed with
  Ed25519 (implemented in pure Python here, RFC 8032 vectors in tests).
  Forged, expired or rolled-back records are rejected by every node.
- **Gossip propagation** — push fanout on publish, digest anti-entropy to
  heal after churn. Verify-first: a forged record dies at the first honest
  node and cannot amplify.
- **Petnames** — humans keep a local book (`"alice" -> m…mesh`) that never
  leaves their machine. Globally unique + secure at the protocol layer,
  human-meaningful at the local layer. Zooko's triangle, answered honestly
  instead of pretended away.

![Demo after publish: converged in 7 rounds](docs/screenshots/demo-published.png)
![30% of nodes killed, resolution still works, forged record dropped](docs/screenshots/demo-churn-forgery.png)

## Measured simulation results

Real runs of the Python simulation (`python -m meshname bench`, seed 42,
5 trials per cell; full data in [`web/benchmark.json`](web/benchmark.json)).
Mesh columns are measured; DNS columns are a stated model (one uncached
central round trip, 20 ms + jitter; central server dies with probability =
churn, so expected success = 1 − churn).

| Nodes | Propagation rounds | Messages | Mesh resolve success @ churn 0 / 10% / 30% / 50% | DNS-model success @ 50% churn |
|------:|-------------------:|---------:|--------------------------------------------------:|------------------------------:|
| 10    | 2.8 | 35    | 1.00 / 1.00 / 1.00 / 1.00 | 0.50 |
| 50    | 4.8 | 254   | 1.00 / 1.00 / 1.00 / 1.00 | 0.50 |
| 100   | 6.0 | 641   | 1.00 / 1.00 / 1.00 / 1.00 | 0.50 |
| 250   | 7.2 | 1,849 | 1.00 / 1.00 / 1.00 / 1.00 | 0.50 |

Reading it honestly:

- Propagation rounds grow logarithmically (2.8 → 7.2 as the network grows
  25×), as epidemic gossip should.
- Resolve latency in the mesh column is 0 hops / 0 ms because after gossip
  converges and anti-entropy heals, resolution is a local-store hit. That
  is the design's point — but it is **not** apples-to-apples with an
  uncached DNS round trip, and the benchmark notes say so.
- Churn resilience is the real result: kill half the network, run three
  healing gossip rounds, and every sampled resolution still returns the
  verified record. The central model, by construction, is a coin flip.
- Message cost is the price: ~1,849 messages to flood 250 nodes with
  naive push fanout. Digest anti-entropy is far cheaper; push is for
  publish-time speed.

## Quickstart

```bash
git clone https://github.com/GeltraxGT/meshname.git
cd meshname
python3 -m meshname name     # generate a keypair, print your mesh name
python3 -m meshname demo     # 25-node network: publish + resolve trace
python3 -m meshname bench --quick
python3 -m unittest discover -s tests
```

Python 3.10+, standard library only. Or open the
[live demo](https://geltraxgt.github.io/meshname/): publish a record,
watch gossip spread, kill 30% of nodes, resolve anyway, inject a forged
record and watch it die at the first node.

## How it works

Full protocol in [SPEC.md](SPEC.md). In code:

- `meshname/keys.py` — pure-Python Ed25519 (RFC 8032), mesh name derivation
- `meshname/records.py` — signed records, replay/rollback-proof store
- `meshname/petnames.py` — local petname book with hijack guard
- `meshname/node.py`, `meshname/network.py` — nodes, push gossip,
  anti-entropy, BFS resolution, churn
- `meshname/benchmark.py`, `meshname/cli.py` — simulation benchmark + CLI
- `web/` — canvas demo mirroring the protocol rules in JavaScript
  (labelled simulation; the browser holds no real keys)

## Honest limits

- **Simulation scale.** 10–250 programmatic nodes, simulated latencies.
  This proves the protocol mechanics, not internet-scale performance.
- **Sybil / eclipse attacks are discussed in the spec, not solved.**
  Identities are free; peer-diversity policy is future work. Signatures
  mean attackers can starve resolution, never forge it.
- **Key loss = name loss.** No registrar to appeal to. Signed successor
  records for rotation are designed in the spec, not implemented.
- **No privacy.** Gossip and queries reveal interest; no onion routing.
- **Pure-Python crypto** for transparency; production would use audited
  native Ed25519 and consider post-quantum signatures.
- Names are 58 characters of base32. Petnames fix memorability locally;
  there is no global human-readable namespace, by design.

## What it could become

- Real transport (UDP/QUIC) with NAT traversal and relay endpoints in records
- Key rotation via signed successor records; social recovery of petname books
- Peer-selection and rate-limiting policy measured against Sybil/eclipse sims
- A browser resolver extension: `*.mesh` names resolved from a local node
- Post-quantum signature agility in the record format

## Series

Crazy Concepts "Future Stack" — small, honest models of infrastructure
that could replace pieces of today's stack, built to be measured, not
believed. MIT licence.
