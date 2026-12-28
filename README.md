# TandaHBS Trust Guard Plugin for ElizaOS

Standalone ElizaOS plugin providing trust scoring, wallet verification, and compliance checking across multiple chains.

## Installation

```bash
npm install github:FluxNimbusAi/plugin-tandahbs-trust-guard
```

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

Pre-staged registry configuration available at: `registry/elizaos-registry-entry.json`

This file contains the canonical plugin metadata for ElizaOS marketplace submission.

## Testing

Run the test suite:

```bash
node --test test/plugin.test.mjs
```

All 34 tests should pass, covering unit tests, integration tests, and end-to-end validation scenarios.

## License

MIT License. See LICENSE file for details.
