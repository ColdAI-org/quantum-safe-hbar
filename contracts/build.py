#!/usr/bin/env python3
"""Compile the Cold Quantum contracts with solc's standard JSON interface.

    python3 build.py [path/to/solc]

Writes out/<Contract>.json with the ABI, creation bytecode and runtime
bytecode. Settings match the vendored ZKNOX code's own build (via-IR,
1,000,000 optimizer runs), with the Cancun EVM that Hedera supports.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOLC = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SOLC", "solc")

# Contracts to build: source file -> contract names wanted from it.
TARGETS = {
    "src/ColdMLDSA87.sol": ["ColdMLDSA87"],
    "src/ColdVault.sol": ["ColdVault"],
    "src/Deployer.sol": ["Deployer"],
}

REMAPPINGS = [
    "sstore2/=vendor/sstore2/",
    "InterfaceVerifier/=vendor/InterfaceVerifier/",
]


def main() -> None:
    sources = {path: {"urls": [path]} for path in TARGETS if os.path.exists(os.path.join(HERE, path))}
    request = {
        "language": "Solidity",
        "sources": sources,
        "settings": {
            "remappings": REMAPPINGS,
            "optimizer": {"enabled": True, "runs": 1_000_000},
            "viaIR": True,
            "evmVersion": "cancun",
            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]}},
        },
    }
    result = subprocess.run(
        [SOLC, "--standard-json", "--base-path", HERE, "--allow-paths", HERE],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        cwd=HERE,
        check=True,
    )
    out = json.loads(result.stdout)
    errors = [e for e in out.get("errors", []) if e["severity"] == "error"]
    for e in out.get("errors", []):
        if e["severity"] != "warning" or "SPDX" not in e["message"]:
            print(e["formattedMessage"], file=sys.stderr)
    if errors:
        sys.exit(1)
    os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
    for path, names in TARGETS.items():
        for name in names:
            if path not in out.get("contracts", {}):
                continue
            c = out["contracts"][path][name]
            runtime = c["evm"]["deployedBytecode"]["object"]
            artifact = {
                "contractName": name,
                "abi": c["abi"],
                "bytecode": "0x" + c["evm"]["bytecode"]["object"],
                "deployedBytecode": "0x" + runtime,
            }
            with open(os.path.join(HERE, "out", f"{name}.json"), "w") as f:
                json.dump(artifact, f, indent=1)
            size = len(runtime) // 2
            flag = "" if size <= 24_576 else "  <-- over the 24,576-byte contract limit"
            print(f"{name}: runtime {size:,} bytes, creation {len(c['evm']['bytecode']['object']) // 2:,} bytes{flag}")


if __name__ == "__main__":
    main()
