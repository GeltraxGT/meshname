# MeshName — build contract (binding)

Crazy Concepts "Future Stack". GeltraxGT only. Python stdlib only, 3.10+.
Honest labelling everywhere: this is a simulation-scale prototype of a naming
protocol, not a production DNS replacement. No backdating, no farming.

## Concept

Replace DNS thinking: no central registry, no registrar, no root zone.
A name is self-certifying — derived from the owner's public key — records are
signed by that key, and records spread node-to-node by gossip. Humans use a
local petnames layer ("alice" -> mesh name) that never leaves their machine.

## Slice ownership

- **A (identity)**: `meshname/keys.py`, `meshname/records.py`,
  `meshname/petnames.py`, `tests/test_keys_records.py`
- **B (network)**: `meshname/node.py`, `meshname/network.py`,
  `tests/test_gossip.py`
- **C (benchmark + demo + CLI)**: `meshname/benchmark.py`,
  `meshname/cli.py`, `meshname/__main__.py`, `bin/meshname`,
  `web/index.html`, `web/meshname.css`, `web/meshname.js`,
  `tests/test_benchmark_cli.py`
- **Coordinator**: scaffold, `SPEC.md`, integration, simulation results,
  screenshots/GIF, README, Pages.

## Slice A API

`meshname/keys.py` — Ed25519 (RFC 8032) implemented in pure Python stdlib
(no external crypto). Must pass RFC 8032 test vectors.

- `KeyPair` dataclass: `seed: bytes` (32, private), `public: bytes` (32)
- `generate_keypair(seed: bytes | None = None) -> KeyPair`
  (random via `secrets` when seed is None; deterministic when given)
- `sign(seed: bytes, message: bytes) -> bytes` (64-byte signature)
- `verify(public: bytes, message: bytes, signature: bytes) -> bool`
  (never raises on malformed input; returns False)
- `mesh_name(public: bytes) -> str`:
  `"m" + base32(sha256(public)) lowercase, padding stripped + ".mesh"`
  (52 base32 chars). Self-certifying: anyone can check name <-> key.
- `short_name(public: bytes) -> str`: first 12 base32 chars form, for display.

`meshname/records.py`

- `Record` dataclass with fields: `name: str`, `public_key: str` (hex),
  `endpoints: list[str]`, `seq: int`, `ttl: int` (seconds),
  `issued_at: float`, `signature: str` (hex). `to_dict()` / `from_dict()`.
- `signing_payload(record fields...) -> bytes`: canonical JSON
  (sorted keys, compact separators) of all fields except `signature`.
- `create_record(keypair, endpoints, seq=1, ttl=3600, now=None) -> Record`
- `verify_record(record) -> bool`: name matches `mesh_name(public_key)`,
  signature valid. Never raises.
- `is_expired(record, now) -> bool`: `now > issued_at + ttl`.
- `RecordStore`: `put(record, now=None) -> bool` accepts only records that
  verify, are unexpired, and have `seq` greater than any stored record for
  that name (equal seq + identical content is a no-op False);
  `get(name) -> Record | None`; `names() -> list[str]`;
  `digest() -> dict[str, int]` name -> seq (for anti-entropy);
  `records_newer_than(digest) -> list[Record]`.

`meshname/petnames.py`

- `PetnameBook`: `set(petname, mesh_name)`, `resolve(petname) -> str | None`,
  `remove(petname) -> bool`, `all() -> dict[str, str]`.
  Petnames are local-only, lowercase-normalised, never gossiped.
  Setting an existing petname to a *different* mesh name raises `ValueError`
  unless `force=True` (petname hijack guard).

## Slice B API

`meshname/node.py`

- `Node(node_id: str, keypair=None, endpoints=None)` — generates keypair if
  not given; owns `store: RecordStore`, `peers: set[str]`, `alive: bool`,
  `seq` counter. `own_record(now=None) -> Record` (creates/refreshes with
  incremented seq when endpoints change via `set_endpoints(...)`).
  `receive(record, now=None) -> bool` delegates to store (verify-first:
  forged records are dropped, counted in `dropped_forgeries`).

`meshname/network.py` — discrete-event gossip simulation.

- `Network(size, seed=0, fanout=3, extra_links=2)` builds `size` nodes in a
  ring plus `extra_links` random peers each (seeded RNG, deterministic).
  Simulated per-hop latency: uniform 5–40 ms drawn from seeded RNG.
- `publish(origin_id, now=0.0) -> PropagationResult` — origin's own record
  gossips push-style: each round, every alive node that holds the record
  sends it to `fanout` random alive peers. Rounds continue until all alive
  nodes hold it or `max_rounds` (default 100). Result dataclass:
  `rounds, messages, reached, alive, converged: bool, sim_time_ms`
  (sim_time = rounds × mean hop latency actually drawn).
- `gossip_round(now) -> int` — one anti-entropy round for *all* records
  (digest exchange); returns messages sent. Used to heal after churn.
- `resolve(from_id, name, max_hops=10) -> ResolveResult | None` — local
  store first (0 hops); else BFS peer query over alive nodes; result:
  `record, hops, latency_ms, queried`. Record is verified before return.
- `kill(fraction, seed=None) -> list[str]` — mark that fraction of nodes
  dead (deterministic with seed). `revive_all()`.
- Forged-record injection must be droppable: `inject(record)` delivers a
  record to a random alive node; it must not spread (verify-first).

## Slice C API

`meshname/benchmark.py`

- `run_benchmark(sizes=(10, 50, 100, 250), churn=(0.0, 0.1, 0.3, 0.5),
  seed=42, trials=5) -> dict` with `rows`: per (size, churn) —
  `propagation_rounds`, `propagation_messages`, `resolve_hops`,
  `resolve_latency_ms` (mesh), `resolve_success_rate` (mesh, after churn),
  and the DNS-style central model for comparison: `dns_latency_ms`
  (model: 1 RTT to central resolver, 20 ms + jitter, stated assumption),
  `dns_success_rate` (model: central server is a single point of failure —
  success = 1 - churn applied to the one server, i.e. if the server dies,
  0; stated assumption, computed as expected value).
  All numbers from actual simulation runs; model assumptions in `notes`.
- `main(argv=None) -> int` prints a table; `--json PATH` writes JSON.

`meshname/cli.py` — `python -m meshname <cmd>`:
`demo` (small network, publish, resolve, print trace), `bench`
(benchmark table), `name` (generate keypair, print mesh name + short form;
never print the seed unless `--show-seed` explicitly passed).
Exit codes 0 ok / 2 usage-or-not-found / 1 error.

`web/` — static demo, no external resources. Canvas network graph:
nodes as dots, gossip spread animated round by round, resolution path
highlighted, kill-nodes (churn) control, resolve still succeeds.
Loading state first (never blank), honest header label
"Simulation — programmatic nodes, real gossip rules".
Benchmark table rendered from `web/benchmark.json` if present, with a
clearly-labelled embedded fallback sample if fetch fails.
Keyboard accessible controls; `prefers-reduced-motion` respected.

## Verification bar

- unittest, Python 3.10 + 3.12 CI green before any merge.
- Tests must cover: RFC 8032 vectors, tampered record rejection,
  name/key mismatch rejection, seq replay rejection, petname hijack guard,
  gossip convergence at several sizes, forged record does not spread,
  resolution after 30% churn, benchmark determinism (same seed, same rows).
- Integration: simulation results table in README from real runs,
  screenshots + GIF from the running demo, fresh-clone tests, Pages 200.
