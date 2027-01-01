# TandaHBS Trust Guard Plugin for ElizaOS

[![Glama MCP Score](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau)

Standalone ElizaOS plugin providing trust scoring, wallet verification, and compliance checking across multiple chains.

## Installation

```bash
npm install github:FluxNimbusAi/plugin-tandahbs-trust-guard
```

### Hardened HTTPS Release Tarball (v3.6.4)

For verified integrity installs via the v3.6.4 release tarball:

```bash
curl -fsSL https://github.com/FluxNimbusAi/plugin-tandahbs-trust-guard/releases/download/v3.6.4/tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz -o tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz
sha256sum tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz
# Expected SHA-256 (23,509 bytes): 8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d
echo "8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d  tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz" | sha256sum -c
npm install ./tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz
```

Previous releases:
- v3.6.2 SHA-256: da5d5a5789f734a5bed3a07f221ff8737f734906fd4824fa218c8b6043e1e667
- v3.6.1 SHA-256: eb42f142b2faeef78db1e470c425fed16b7b5d8a0dfce1dba497fa23e3fdb179

## Configuration

The plugin operates with default settings optimized for production use. To disable MCP endpoint integration, set the environment variable:

```bash
ELIZA_TANDAHBS_DISABLE_MCP=true
```

## Eliza Plugin Contract

This plugin implements the standard Eliza plugin interface with:

- **Actions**: Trust score computation, wallet verification, compliance validation
- **Providers**: Multi-chain balance queries, transaction history, token metadata
- **Evaluators**: Risk assessment, anomaly detection, compliance rule evaluation

## Supported Chains

1. World Chain (Chain ID: 480, native USDC and WLD)
2. Base (Chain ID: 8453, native Circle USDC)
3. Ethereum Mainnet (Chain ID: 1, native Circle USDC)
4. Polygon (Chain ID: 137, native Circle USDC)
5. Arbitrum One (Chain ID: 42161, native Circle USDC)
6. Optimism (Chain ID: 10, native Circle USDC)

## Features

- **7 Canonical Assets**: Core trust tokens and verification credentials
- **12 MCP Tools**: Model Context Protocol integration for AI agent coordination
- **22 Challenge Types**: Comprehensive compliance and security validation scenarios
- **50 Proof Mechanisms**: Multi-layered cryptographic verification approaches

## Registry Entry

Pre-staged registry configuration available at: `registry/eliza-v2-curated-catalog-entry.json`

This file contains the canonical plugin metadata for ElizaOS marketplace submission.

## Glama MCP Connector Discovery

- Live Glama Connector: https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau (12 zero-key MCP 1.1.0 tools at https://fluxnimbusai.com/mcp, including direct check_submission_status status polling).

## Testing

Run the test suite:

```bash
node --test test/plugin.test.mjs
```

All 61 tests pass, covering unit tests, integration tests, and end-to-end validation scenarios.

## License

MIT License. See LICENSE file for details.


## Spend-Policy Hooks (Privy, Coinbase AgentKit, AWS Bedrock AgentCore)

### Privy Wallet Integration

```json
{
  "privy_wallet": {
    "challenge_header": "X-TandaHBS-Challenge",
    "auth_schema": "ReadyHeartbeatV1",
    "cost_usd": 0,
    "est_ms": 1900
  }
}
```

### Coinbase AgentKit Action Provider (v3.6.7)

```js
import { createTandaHbsAgentKitActionProvider } from "@tandabill/plugin-tandahbs-trust-guard";
const provider = createTandaHbsAgentKitActionProvider();
provider.getActions(); // check_wallet, evaluate_escrow_triad, x402_quote
// x402_quote settles only native Base Circle USDC 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
// Legacy USDbC is rejected with ERR_LEGACY_USDBC_REJECTED; usdcToTorch0 stays 0
```

### Coinbase AgentKit x402 v2

```json
{
  "x402_version": 2,
  "header": "PAYMENT-REQUIRED",
  "resource": "tandahbs://x402/micro_1c",
  "amount_usd": 0.01,
  "asset": "USDC",
  "accepts_networks": ["eip155:8453", "eip155:137", "eip155:480"]
}
```

### AWS Bedrock AgentCore

```json
{
  "agentcore_policy": {
    "erc8004_validation": "FAIL-CLOSED anti-spoof with issuer whitelist",
    "erc8183_escrow_triad": "3 distinct wallets, commitments, clusters; floor >= 6000 bp"
  }
}
```

### ERC-8004/8183 Summary

ERC-8004: Caller-supplied issuer fields trigger ERR_CALLER_ISSUER_SPOOF. Only guardOpts.issuers or RATIFIED_ATTESTERS whitelist accepted. Rejected prefixes blocked before whitelist check.

ERC-8183: Escrow triad requires 3 distinct wallets, 3 distinct sponsor commitments, 3 distinct cluster IDs, and evaluator verifiedFloorBp >= 6000. Missing judgment layer flagged as TandaHBS-3Seat-Evaluator.
