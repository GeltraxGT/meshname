# MeshName Protocol Specification

Status: experimental prototype specification (Crazy Concepts "Future Stack").
This document describes the protocol as implemented in this repository.
It is a research toy at simulation scale, not a deployed standard.

## 1. Motivation

DNS answers "where is `example.com`?" by trusting a hierarchy: root zone,
registries, registrars, authoritative servers. Names are rented, can be
seized, expire, and resolution depends on infrastructure you do not control.

MeshName asks: what if a name needed no one's permission and no central
registry — if owning a name meant holding a key, and finding a name meant
asking your neighbours?

## 2. Names

A MeshName is **self-certifying**: it is derived from the owner's Ed25519
public key.

```
name = "m" + base32_lower_nopad( SHA-256(public_key) ) + ".mesh"
```

- 52 base32 characters (256 bits). Collisions are computationally infeasible.
- Anyone given a public key can recompute the name. Anyone given a name and
  a record can check the record's key really owns that name. No registry,
  no allocation, no expiry of the name itself — only records expire.
- Trade-off, stated plainly: names are not human-memorable and not
  first-come-first-served words. Section 6 (petnames) is the answer.

## 3. Records

A record binds a name to endpoints (addresses, relays, service hints):

| Field        | Type        | Meaning                                  |
|--------------|-------------|------------------------------------------|
| `name`       | string      | mesh name (section 2)                    |
| `public_key` | hex string  | Ed25519 public key owning the name       |
| `endpoints`  | string list | where the owner can be reached           |
| `seq`        | integer     | monotonic version, starts at 1           |
| `ttl`        | integer     | record lifetime in seconds               |
| `issued_at`  | float       | Unix time of issue                       |
| `signature`  | hex string  | Ed25519 signature over canonical JSON of all other fields |

Canonical form: JSON with sorted keys and compact separators, UTF-8.

A node MUST reject a record when: the name does not match the hash of
`public_key`; the signature does not verify; the record is expired
(`now > issued_at + ttl`); or `seq` is not greater than the stored record
for that name (replay / rollback protection).

## 4. Propagation (gossip)

There is no authoritative server. Records spread by epidemic gossip:

- **Push on publish**: the owner (and every node that newly learns a record)
  forwards it to `fanout` randomly chosen alive peers per round.
- **Anti-entropy**: periodically, peers exchange digests (`name -> seq`)
  and request records newer than their own. This heals partitions and
  churn losses.
- **Verify-first**: a node verifies a record before storing *or forwarding*
  it. Forged records die at the first honest node; they cannot amplify.

Expected behaviour (measured in this repo's simulation): propagation rounds
grow logarithmically with network size; message count is O(fanout × N log N)
in the push phase and much less with digest-based anti-entropy.

## 5. Resolution

To resolve a name, a node checks its local store first (0 hops — the common
case once gossip has converged). On a miss it queries peers breadth-first
up to a hop limit, verifies any record it receives, caches it, and returns
it. Resolution therefore works with no infrastructure beyond peers, and
keeps working while a large fraction of nodes are dead, as long as the
surviving graph stays connected and at least one holder survives.

Comparison model used in benchmarks: DNS-style central resolution is one
round trip to a resolver backed by authoritative servers — fast when it
works, total failure when the central path is down or censored. MeshName
trades a few extra hops on a cold cache for having no single point of
failure or control.

## 6. Petnames

Humans do not memorise 52-character names. Each user keeps a **local**
petname book: `"alice" -> m…mesh`, `"blog" -> m…mesh`. Petnames:

- never leave the local machine and are never gossiped;
- need no global consensus (your "alice" and my "alice" may differ);
- are guarded against silent rebinding: changing a petname to a different
  mesh name requires explicit force.

This is the Zooko's-triangle escape hatch used by systems like Tahoe-LAFS
and GNUnet: globally unique + secure names at the protocol layer,
human-meaningful names at the local layer. You cannot have all three in
one global namespace; MeshName stops pretending otherwise.

## 7. Security considerations (honest limits)

- **Key loss = name loss.** There is no registrar to appeal to. Key rotation
  requires publishing a successor record signed by the old key (future work;
  not implemented here).
- **Sybil attacks**: identities are free, so an attacker can mint many
  nodes. Gossip fanout and peer diversity mitigate eclipse risk but do not
  solve it. Not solved here.
- **Eclipse attacks**: if all of a victim's peers are hostile, resolution
  can be starved (but not forged — signatures still verify). Peer selection
  policy is future work.
- **Privacy**: gossip reveals which records a node holds/forwards; queries
  reveal interest. No onion routing or query privacy here.
- **Spam / storage**: anyone can publish records; nodes need rate limits,
  size caps and TTL enforcement (TTL is implemented; quotas are not).
- **Time**: expiry relies on loosely synchronised clocks.
- **Crypto**: Ed25519 + SHA-256, implemented in pure Python in this repo
  for transparency. A production version would use audited native crypto
  and consider post-quantum signatures.

## 8. What this prototype proves and does not prove

Proves (in simulation, with tests): self-certifying names verify without a
registry; signed records cannot be forged or rolled back; gossip converges
at tested scales; resolution survives substantial churn; forged records do
not spread.

Does not prove: internet-scale performance, NAT traversal, Sybil/eclipse
resistance, usability for non-technical users, or that anyone should
replace DNS tomorrow. It is a small, honest model of a different future —
built to be measured, not believed.
