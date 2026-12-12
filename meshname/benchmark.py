"""Benchmark: MeshName gossip vs a DNS-style central model.

Mesh numbers come from real ``Network`` simulation runs (slice B) using
self-certifying names (slice A).  The DNS column is an explicitly stated
model, not a measurement:

* latency: one round trip to a central resolver, 20 ms + seeded
  Uniform(0, 10) ms jitter, uncached;
* success: the central server is a single point of failure.  Under churn
  ``c`` it dies with probability ``c``, in which case resolution fails
  totally (0); otherwise it succeeds (1).  The reported value is the
  expected value, ``1 - churn``.

Method per (size, trial): publish one node's record, then for each churn
level take an independent copy of the published network, kill that
fraction of nodes, run healing anti-entropy gossip rounds, and resolve
the published name from random alive nodes.  Propagation is therefore
measured before churn (paired across churn levels); resolve success is
measured after churn + healing.

Deterministic given ``seed``.  Standard library only.
"""

from __future__ import annotations

import argparse
import copy
import inspect
import json
import random
import sys

# Healing anti-entropy rounds after churn, before resolving.
HEALING_ROUNDS = 3
# Resolve attempts per trial (capped by the number of alive nodes).
MAX_RESOLVE_ATTEMPTS = 20
# DNS model constants (stated assumptions, see module docstring).
DNS_BASE_LATENCY_MS = 20.0
DNS_JITTER_MS = 10.0

ROW_KEYS = (
    "size",
    "churn",
    "propagation_rounds",
    "propagation_messages",
    "resolve_hops",
    "resolve_latency_ms",
    "resolve_success_rate",
    "dns_latency_ms",
    "dns_success_rate",
)

NOTES = [
    "Mesh numbers are measured from real Network simulation runs: publish "
    "one node's signed record by fanout gossip, then resolve it from "
    "random alive nodes.",
    "Propagation rounds/messages are measured on publish, before churn; "
    "each churn level starts from an independent copy of the same "
    "published network (paired comparison).",
    "After killing the churn fraction, 3 anti-entropy gossip rounds run "
    "to heal before resolving; healing messages are not counted in "
    "propagation_messages.",
    "Resolve attempts: up to 20 random alive nodes per trial. A local-store "
    "hit is 0 hops and 0 ms (the common case once gossip has converged), "
    "so mesh resolve latency is mostly cache-hit latency; non-local "
    "resolves use the Network's simulated per-hop latency.",
    "Mesh resolve_success_rate is the fraction of attempts that returned "
    "the verified record; hops/latency are averaged over successful "
    "attempts only (0.0 when none succeeded).",
    "DNS model (assumption, not measured): one uncached round trip to a "
    "central resolver, 20 ms + Uniform(0, 10) ms seeded jitter.",
    "DNS success model (assumption): the central server is a single point "
    "of failure -- it dies with probability equal to churn, causing total "
    "resolution failure; dns_success_rate is the expected value 1 - churn.",
    "Simulation scale only: programmatic nodes, real gossip rules; not a "
    "production DNS replacement and not an internet-scale measurement.",
]


# --------------------------------------------------------------------------
# Defensive accessors for slice A/B objects.
#
# CONTRACT.md fixes the public APIs, but result objects may be dataclasses
# and the node registry may be a dict or a list.  These helpers accept the
# contracted shapes without assuming private layout beyond that.
# --------------------------------------------------------------------------

def _field(obj, name, default=None):
    """Read ``name`` from a dataclass/object or a dict."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _node_id_of(node, fallback):
    for attr in ("node_id", "id", "name"):
        value = getattr(node, attr, None)
        if isinstance(value, str) and value:
            return value
    return fallback


def _nodes_map(network):
    """Return ``{node_id: node}`` for a Network, per the contract shape."""
    nodes = getattr(network, "nodes", None)
    if isinstance(nodes, dict):
        return dict(nodes)
    if isinstance(nodes, (list, tuple, set)):
        result = {}
        for index, node in enumerate(nodes):
            result[_node_id_of(node, str(index))] = node
        return result
    node_ids = getattr(network, "node_ids", None)
    if isinstance(node_ids, (list, tuple, set)):
        return {str(node_id): None for node_id in node_ids}
    raise TypeError(
        "Network exposes no node registry (expected .nodes dict/list); "
        "cannot discover node ids"
    )


def _alive_ids(network):
    """Sorted ids of alive nodes (sorted for determinism)."""
    alive = []
    for node_id, node in _nodes_map(network).items():
        if node is None or getattr(node, "alive", True):
            alive.append(node_id)
    return sorted(alive, key=str)


def _all_ids(network):
    return sorted(_nodes_map(network), key=str)


def _make_network(size, seed):
    from .network import Network

    try:
        return Network(size, seed=seed, fanout=3, extra_links=2)
    except TypeError:
        # Positional form from the contract signature.
        return Network(size, seed, 3, 2)


def _call_publish(network, origin_id):
    publish = network.publish
    try:
        params = inspect.signature(publish).parameters
        required = [
            p for p in params.values()
            if p.default is inspect.Parameter.empty
            and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
    except (TypeError, ValueError):
        required = []
    if len(required) > 1:
        return publish(origin_id, 0.0)
    return publish(origin_id)


def _call_gossip_round(network):
    gossip = network.gossip_round
    try:
        params = inspect.signature(gossip).parameters
        required = [
            p for p in params.values()
            if p.default is inspect.Parameter.empty
            and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
    except (TypeError, ValueError):
        required = []
    if required:
        return gossip(0.0)
    return gossip()


def _call_kill(network, fraction, seed):
    try:
        return network.kill(fraction, seed=seed)
    except TypeError:
        return network.kill(fraction, seed)


def _public_key_bytes(node):
    """Best-effort extraction of a node's Ed25519 public key bytes."""
    if node is None:
        return None
    for holder_attr in ("keypair", "key_pair", "keys"):
        holder = getattr(node, holder_attr, None)
        public = getattr(holder, "public", None)
        if isinstance(public, (bytes, bytearray)) and public:
            return bytes(public)
    for attr in ("public_key", "public", "public_key_bytes"):
        value = getattr(node, attr, None)
        if isinstance(value, (bytes, bytearray)) and value:
            return bytes(value)
        if isinstance(value, str) and value:
            try:
                return bytes.fromhex(value)
            except ValueError:
                continue
    return None


def _published_name(network, origin_id):
    """Name of the origin's published record.

    Preferred: derive it from the origin's public key via
    ``mesh_name(public)`` (self-certifying, no side effects).  Fallbacks:
    the origin store's names, then ``own_record().name``.
    """
    node = _nodes_map(network).get(origin_id)
    public = _public_key_bytes(node)
    if public is not None:
        try:
            from .keys import mesh_name

            return mesh_name(public)
        except Exception:
            pass
    store = getattr(node, "store", None)
    names = getattr(store, "names", None)
    if callable(names):
        stored = list(names())
        if stored:
            return sorted(stored)[0]
    own_record = getattr(node, "own_record", None)
    if callable(own_record):
        name = _field(own_record(), "name")
        if name:
            return name
    for attr in ("mesh_name", "name"):
        value = getattr(node, attr, None)
        if isinstance(value, str) and value.endswith(".mesh"):
            return value
    raise RuntimeError(f"could not determine published name for {origin_id!r}")


# --------------------------------------------------------------------------
# Benchmark
# --------------------------------------------------------------------------

def _validate(sizes, churn, trials):
    if not sizes:
        raise ValueError("sizes must be non-empty")
    for size in sizes:
        if not isinstance(size, int) or isinstance(size, bool) or size < 1:
            raise ValueError(f"size must be a positive int, got {size!r}")
    if not churn:
        raise ValueError("churn must be non-empty")
    for fraction in churn:
        if not (0.0 <= float(fraction) <= 1.0):
            raise ValueError(f"churn must be within [0, 1], got {fraction!r}")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 1:
        raise ValueError(f"trials must be a positive int, got {trials!r}")


def run_benchmark(sizes=(10, 50, 100, 250), churn=(0.0, 0.1, 0.3, 0.5),
                  seed=42, trials=5):
    """Run the benchmark; return ``{"rows": [...], "notes": [...]}``.

    Each row has exactly the keys in ``ROW_KEYS``.  Deterministic given
    ``seed``: same seed, same rows.
    """
    sizes = tuple(sizes)
    churn = tuple(float(c) for c in churn)
    _validate(sizes, churn, trials)

    rng = random.Random(seed)
    dns_rng = random.Random(f"meshname-dns-{seed}")

    # Accumulators keyed by (size, churn).
    acc = {}
    for size in sizes:
        for fraction in churn:
            acc[(size, fraction)] = {
                "rounds": 0.0,
                "messages": 0.0,
                "publish_runs": 0,
                "attempts": 0,
                "successes": 0,
                "hops": 0.0,
                "latency_ms": 0.0,
                "dns_latency_ms": 0.0,
                "dns_attempts": 0,
            }

    for size in sizes:
        for _trial in range(trials):
            network_seed = rng.randrange(2 ** 31)
            network = _make_network(size, network_seed)
            ids = _all_ids(network)
            if not ids:
                raise RuntimeError("Network built with no nodes")
            origin_id = rng.choice(ids)
            result = _call_publish(network, origin_id)
            name = _published_name(network, origin_id)
            rounds = float(_field(result, "rounds", 0) or 0)
            messages = float(_field(result, "messages", 0) or 0)

            for fraction in churn:
                bucket = acc[(size, fraction)]
                bucket["rounds"] += rounds
                bucket["messages"] += messages
                bucket["publish_runs"] += 1

                # Independent copy per churn level so kill/heal/resolve
                # for one level cannot contaminate another.  Fall back
                # to a fresh, identically-seeded network (re-published)
                # if the Network object cannot be deep-copied.
                try:
                    trial_net = copy.deepcopy(network)
                except Exception:
                    trial_net = _make_network(size, network_seed)
                    _call_publish(trial_net, origin_id)

                if fraction > 0.0:
                    _call_kill(trial_net, fraction,
                               seed=rng.randrange(2 ** 31))
                for _ in range(HEALING_ROUNDS):
                    _call_gossip_round(trial_net)

                alive = _alive_ids(trial_net)
                attempts = min(MAX_RESOLVE_ATTEMPTS, len(alive))
                queriers = rng.sample(alive, attempts) if attempts else []
                for from_id in queriers:
                    bucket["attempts"] += 1
                    bucket["dns_attempts"] += 1
                    bucket["dns_latency_ms"] += (
                        DNS_BASE_LATENCY_MS
                        + dns_rng.uniform(0.0, DNS_JITTER_MS)
                    )
                    resolved = trial_net.resolve(from_id, name)
                    if resolved is not None:
                        bucket["successes"] += 1
                        bucket["hops"] += float(
                            _field(resolved, "hops", 0) or 0)
                        bucket["latency_ms"] += float(
                            _field(resolved, "latency_ms", 0.0) or 0.0)
                if not queriers:
                    # Still draw one DNS latency sample so the model
                    # column is defined when no mesh attempt was possible.
                    bucket["dns_attempts"] += 1
                    bucket["dns_latency_ms"] += (
                        DNS_BASE_LATENCY_MS
                        + dns_rng.uniform(0.0, DNS_JITTER_MS)
                    )

    rows = []
    for size in sizes:
        for fraction in churn:
            bucket = acc[(size, fraction)]
            runs = bucket["publish_runs"] or 1
            successes = bucket["successes"]
            attempts = bucket["attempts"]
            rows.append({
                "size": int(size),
                "churn": round(float(fraction), 4),
                "propagation_rounds": round(bucket["rounds"] / runs, 2),
                "propagation_messages": round(bucket["messages"] / runs, 1),
                "resolve_hops": round(
                    bucket["hops"] / successes, 3) if successes else 0.0,
                "resolve_latency_ms": round(
                    bucket["latency_ms"] / successes, 2) if successes else 0.0,
                "resolve_success_rate": round(
                    successes / attempts, 4) if attempts else 0.0,
                "dns_latency_ms": round(
                    bucket["dns_latency_ms"] / bucket["dns_attempts"], 2)
                if bucket["dns_attempts"] else DNS_BASE_LATENCY_MS,
                # Expected value: single central server dies with
                # probability == churn, causing total failure.
                "dns_success_rate": round(1.0 - float(fraction), 4),
            })

    return {"rows": rows, "notes": list(NOTES)}


def format_table(result):
    """Render a benchmark result dict as a plain-text table."""
    header = (
        f"{'size':>6} {'churn':>6} {'rounds':>8} {'messages':>10} "
        f"{'hops':>7} {'mesh_ms':>9} {'mesh_ok':>8} "
        f"{'dns_ms':>8} {'dns_ok':>7}"
    )
    lines = [
        "MeshName benchmark (simulation; DNS column is a stated model)",
        header,
        "-" * len(header),
    ]
    for row in result["rows"]:
        lines.append(
            f"{row['size']:>6} {row['churn']:>6.2f} "
            f"{row['propagation_rounds']:>8.2f} "
            f"{row['propagation_messages']:>10.1f} "
            f"{row['resolve_hops']:>7.3f} "
            f"{row['resolve_latency_ms']:>9.2f} "
            f"{row['resolve_success_rate']:>8.4f} "
            f"{row['dns_latency_ms']:>8.2f} "
            f"{row['dns_success_rate']:>7.4f}"
        )
    lines.append("")
    lines.append("Notes / assumptions:")
    for note in result["notes"]:
        lines.append(f"  - {note}")
    return "\n".join(lines)


def main(argv=None):
    """CLI entry: print the table; ``--json PATH`` also writes JSON."""
    parser = argparse.ArgumentParser(
        prog="meshname-benchmark",
        description="MeshName gossip benchmark vs DNS-style central model.",
    )
    parser.add_argument("--json", metavar="PATH",
                        help="write benchmark JSON to PATH")
    parser.add_argument("--quick", action="store_true",
                        help="small sizes/trials for a fast run")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trials", type=int, default=None)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits 2 on usage errors, 0 on --help.
        return int(exc.code or 0)

    if args.quick:
        kwargs = {"sizes": (10, 25), "churn": (0.0, 0.3),
                  "seed": args.seed, "trials": args.trials or 2}
    else:
        kwargs = {"seed": args.seed, "trials": args.trials or 5}
    try:
        result = run_benchmark(**kwargs)
        print(format_table(result))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=2)
                handle.write("\n")
            print(f"\nWrote {args.json}")
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
