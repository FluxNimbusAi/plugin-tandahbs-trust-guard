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
