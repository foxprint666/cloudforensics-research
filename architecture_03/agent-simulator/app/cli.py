"""CLI entrypoint for the Architecture 03 Multi-Agent Simulator."""

from __future__ import annotations

import argparse
import asyncio
import json

from .config import SimulatorConfig
from .orchestrator import MultiAgentOrchestrator


async def _run_smoke() -> int:
    cfg = SimulatorConfig()
    async with MultiAgentOrchestrator(cfg) as sim:
        tree = await sim.build_delegation_tree()
        summary = {
            "correlation_id": tree.correlation_id,
            "nodes": [
                {
                    "actor": n.actor_name,
                    "delegation_id": str(n.delegation_id),
                    "parent_delegation_id": str(n.parent_delegation_id)
                    if n.parent_delegation_id
                    else None,
                    "jti": n.token.claims.jti,
                    "fp_prefix": n.token.fingerprint_sha256[:12],
                }
                for n in tree.all_nodes()
            ],
        }
        print(json.dumps(summary, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Arch 03 Multi-Agent Simulator CLI")
    parser.add_argument(
        "command",
        choices=["smoke"],
        default="smoke",
        nargs="?",
        help="Simulator command to execute.",
    )
    args = parser.parse_args()
    if args.command == "smoke":
        return asyncio.run(_run_smoke())
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
