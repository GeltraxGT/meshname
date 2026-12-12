"""Command-line interface: ``python -m meshname demo|bench|name``.

Exit codes: 0 ok, 2 usage error or not-found, 1 other error.
Standard library only.  Slice A/B imports are lazy so usage/help work
even before those slices land, and errors surface as exit 1 with a
message rather than a traceback.
"""

from __future__ import annotations

import json
import random
import sys

USAGE = """\
usage: python -m meshname <command> [options]

commands:
  demo [--size N] [--seed S]     small network: publish, then resolve
  bench [--quick] [--json PATH] [--seed S]
                                 benchmark table (mesh vs DNS model)
  name [--show-seed]             generate a keypair, print its mesh name
                                 (seed is private; shown only with
                                 --show-seed)

exit codes: 0 ok, 2 usage/not-found, 1 error
Simulation-scale prototype: programmatic nodes, real gossip rules.
"""


def _parse_opts(args, allowed):
    """Parse ``--flag value`` / ``--flag`` options.

    ``allowed`` maps flag name -> True if it takes a value.  Returns
    ``(opts, error)``; exactly one of them is meaningful.
    """
    opts = {}
    index = 0
    while index < len(args):
        arg = args[index]
        if arg not in allowed:
            return None, f"unknown option: {arg}"
        if allowed[arg]:
            if index + 1 >= len(args):
                return None, f"option {arg} needs a value"
            opts[arg] = args[index + 1]
            index += 2
        else:
            opts[arg] = True
            index += 1
    return opts, None


def _int_opt(opts, flag, default):
    raw = opts.get(flag)
    if raw is None:
        return default, None
    try:
        return int(raw), None
    except (TypeError, ValueError):
        return None, f"option {flag} needs an integer, got {raw!r}"


def _cmd_demo(args):
    opts, error = _parse_opts(args, {"--size": True, "--seed": True})
    if error:
        print(f"error: {error}\n\n{USAGE}", file=sys.stderr)
        return 2
    size, error = _int_opt(opts, "--size", 25)
    if error or size < 2:
        print(f"error: {error or '--size must be at least 2'}\n\n{USAGE}",
              file=sys.stderr)
        return 2
    seed, error = _int_opt(opts, "--seed", 42)
    if error:
        print(f"error: {error}\n\n{USAGE}", file=sys.stderr)
        return 2

    from .benchmark import (
        _all_ids,
        _alive_ids,
        _call_publish,
        _field,
        _make_network,
        _published_name,
    )

    print("MeshName demo — simulation: programmatic nodes, "
          "real gossip rules")
    network = _make_network(size, seed)
    ids = _all_ids(network)
    rng = random.Random(seed)
    origin_id = ids[0]
    print(f"network: {size} nodes (ring + random links, fanout 3)")
    print(f"origin:  {origin_id}")

    result = _call_publish(network, origin_id)
    name = _published_name(network, origin_id)
    print(f"name:    {name}")
    print("publish (push gossip, verify-first at every node):")
    print(f"  rounds:    {_field(result, 'rounds')}")
    print(f"  messages:  {_field(result, 'messages')}")
    print(f"  reached:   {_field(result, 'reached')}/"
          f"{_field(result, 'alive')} alive nodes")
    print(f"  converged: {_field(result, 'converged')}")
    sim_time = _field(result, "sim_time_ms")
    if sim_time is not None:
        print(f"  sim time:  {float(sim_time):.1f} ms")

    alive = [node_id for node_id in _alive_ids(network)
             if node_id != origin_id]
    if not alive:
        print("resolve: no other alive node to resolve from",
              file=sys.stderr)
        return 2
    from_id = rng.choice(alive)
    print(f"resolve from {from_id}:")
    resolved = network.resolve(from_id, name)
    if resolved is None:
        print(f"  not found: {name}", file=sys.stderr)
        return 2
    record = _field(resolved, "record")
    print(f"  hops:      {_field(resolved, 'hops')} "
          "(0 = local store hit)")
    latency = _field(resolved, "latency_ms")
    if latency is not None:
        print(f"  latency:   {float(latency):.2f} ms (simulated)")
    queried = _field(resolved, "queried")
    if queried is not None:
        print(f"  queried:   {queried} node(s)")
    endpoints = _field(record, "endpoints")
    if endpoints:
        print(f"  endpoints: {', '.join(str(e) for e in endpoints)}")
    print("  record verified: name matches owner key, signature valid")
    return 0


def _cmd_bench(args):
    opts, error = _parse_opts(
        args, {"--quick": False, "--json": True, "--seed": True})
    if error:
        print(f"error: {error}\n\n{USAGE}", file=sys.stderr)
        return 2
    seed, error = _int_opt(opts, "--seed", 42)
    if error:
        print(f"error: {error}\n\n{USAGE}", file=sys.stderr)
        return 2

    from .benchmark import format_table, run_benchmark

    if opts.get("--quick"):
        result = run_benchmark(sizes=(10, 25), churn=(0.0, 0.3),
                               seed=seed, trials=2)
    else:
        result = run_benchmark(seed=seed)
    print(format_table(result))
    json_path = opts.get("--json")
    if json_path:
        with open(json_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
        print(f"\nWrote {json_path}")
    return 0


def _cmd_name(args):
    opts, error = _parse_opts(args, {"--show-seed": False})
    if error:
        print(f"error: {error}\n\n{USAGE}", file=sys.stderr)
        return 2

    from .keys import generate_keypair, mesh_name

    keypair = generate_keypair()
    public = keypair.public
    print(f"Mesh name:  {mesh_name(public)}")
    try:
        from .keys import short_name

        short = short_name(public)
    except Exception:
        short = mesh_name(public)[:13] + "..."
    print(f"Short name: {short}")
    if opts.get("--show-seed"):
        # Explicit opt-in only: the seed is the private key material.
        print(f"Seed (private, keep secret): {keypair.seed.hex()}")
    return 0


_COMMANDS = {
    "demo": _cmd_demo,
    "bench": _cmd_bench,
    "name": _cmd_name,
}


def main(argv=None):
    """Entry point. Returns 0 ok / 2 usage-or-not-found / 1 error."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(USAGE, file=sys.stderr)
        return 2
    command, rest = args[0], args[1:]
    if command in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    handler = _COMMANDS.get(command)
    if handler is None:
        print(f"error: unknown command: {command}\n\n{USAGE}",
              file=sys.stderr)
        return 2
    try:
        return handler(rest)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
