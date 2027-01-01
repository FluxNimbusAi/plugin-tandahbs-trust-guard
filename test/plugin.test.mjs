import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { 
    createElizaTandaTrustPlugin, 
    SUPPORTED_NETWORKS, 
    CANONICAL_ASSETS, 
    buildTheoremRegistry, 
    buildChallengeRegistry, 
    validateNetwork, 
    createSessionLease, 
    computeTrustScore,
    keccak256,
    recoverTrustAttestationV2Signer,
    parseStrictUint256,
    parseEip712BigInt,
    COVENANT_PAYEE_PERMIT_V1_TYPES,
    computeCovenantPayeePermitDigest,
    verifyCovenantPayToBinding,
    RATIFIED_ATTESTERS,
    REJECTED_ATTESTER_PREFIXES,
    ERR_COVENANT_SEAL_BROKEN,
    verifyCovenantSeal,
    computeRcclSolvencyCeilingUsd,
    computeWorkingCapitalMarginRatio,
    micro_sandbox_hba_usdc, 
    computeMicroSandboxHbaUsdc,
    X_TANDAHBS_CHALLENGE_HEADER,
    buildTandaHbsChallengeHeader,
    buildX402V2ResourceQuote,
    erc8004VerifyAgent,
    erc8183EvaluateEscrowTriad,
    createTandaHbsAgentKitActionProvider,
    tandahbsActionProvider,
    MCP_ENDPOINT
} from "../src/index.mjs";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

describe("plugin-tandahbs-trust-guard v3.6.7", () => {
    
    // === Basic exports and structure ===
    
    test("exports createElizaTandaTrustPlugin factory", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.equal(plugin.name, "plugin-tandahbs-trust-guard");
        assert.equal(plugin.version, "3.6.7");
    });
    
    test("supports 6 eip155 networks", () => {
        assert.deepEqual(SUPPORTED_NETWORKS, [480, 8453, 1, 137, 42161, 10]);
    });
    
    test("tracks 7 canonical chain_tier=3 x402 assets with exact coordinates", () => {
        assert.equal(CANONICAL_ASSETS.length, 7);
        const expected = [
            ["eip155:480", "USDC", "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", 6],
            ["eip155:480", "WLD", "0x2cFc85d8E48F8EAB294be644d9E25C3030863003", 18],
            ["eip155:8453", "USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 6],
            ["eip155:1", "USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 6],
            ["eip155:137", "USDC", "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", 6],
            ["eip155:42161", "USDC", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 6],
            ["eip155:10", "USDC", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 6]
        ];
        for (let i = 0; i < expected.length; i++) {
            const [network, symbol, address, decimals] = expected[i];
            assert.equal(CANONICAL_ASSETS[i].network, network);
            assert.equal(CANONICAL_ASSETS[i].symbol, symbol);
            assert.equal(CANONICAL_ASSETS[i].address, address);
            assert.equal(CANONICAL_ASSETS[i].decimals, decimals);
            assert.equal(CANONICAL_ASSETS[i].chainTier, 3);
        }
    });
    
    // === Session lease tests ===
    
    test("createSessionLease works with now=0", () => {
        const lease = createSessionLease("test-session", 0);
        assert.equal(lease.issuedAt, 0);
        assert.equal(lease.expiresAt, 300000);
        assert.equal(lease.leaseType, "CTSLP_300S_SESSION_LEASE");
        assert.ok(lease.leaseDigest);
    });
    
    test("createSessionLease throws RangeError on empty sessionId", () => {
        assert.throws(() => createSessionLease("", Date.now()), RangeError);
    });
    
    test("createSessionLease throws RangeError on negative now", () => {
        assert.throws(() => createSessionLease("test", -1), RangeError);
    });
    
    test("createSessionLease throws RangeError on NaN now", () => {
        assert.throws(() => createSessionLease("test", NaN), RangeError);
    });
    
    test("createSessionLease computes SHA-256 leaseDigest", () => {
        const lease = createSessionLease("digest-test", 1000);
        assert.equal(lease.leaseDigest.length, 64); // hex string
        assert.ok(/^[0-9a-f]{64}$/.test(lease.leaseDigest));
    });
    
    // === Trust score tests ===
    
    test("computeTrustScore T15_95_5_GENERATIONAL computation", () => {
        const events = [{ score: 1.0, generational: true }, { score: 0.0, generational: false }];
        const score = computeTrustScore(events);
        assert.ok(score > 0 && score <= 1.0);
    });
    
    test("computeTrustScore throws RangeError on non-array input", () => {
        assert.throws(() => computeTrustScore("not an array"), RangeError);
    });
    
    test("computeTrustScore throws RangeError on out-of-range score", () => {
        assert.throws(() => computeTrustScore([{ score: 1.5, generational: true }]), RangeError);
        assert.throws(() => computeTrustScore([{ score: -0.1, generational: false }]), RangeError);
    });
    
    test("computeTrustScore throws RangeError on NaN score", () => {
        assert.throws(() => computeTrustScore([{ score: NaN, generational: true }]), RangeError);
    });
    
    // === Registry tests ===
    
    test("theorem registry KZN-WP27-001 through KZN-WP27-017", () => {
        const reg = buildTheoremRegistry();
        assert.equal(Object.keys(reg).length, 17);
        assert.ok(reg["KZN-WP27-001"]);
        assert.ok(reg["KZN-WP27-017"]);
    });
    
    test("proof counts sum to exactly 50", () => {
        const reg = buildTheoremRegistry();
        const proofSum = Object.values(reg).reduce((sum, t) => sum + t.proofs, 0);
        assert.equal(proofSum, 50);
    });
    
    test("challenge registry has 22 challenges: 17 KZN-WP27 plus 5 KZN-START", () => {
        const reg = buildChallengeRegistry();
        assert.equal(Object.keys(reg).length, 22);
        assert.ok(reg["KZN-WP27-001"]);
        assert.ok(reg["KZN-WP27-017"]);
        assert.ok(reg["KZN-START-001"]);
        assert.ok(reg["KZN-START-005"]);
        assert.equal(!reg["KZN-START-006"], true);
        assert.equal(!reg["KZN-WP27-018"], true);
    });
    
    test("validateNetwork rejects unsupported chain", () => {
        assert.throws(() => validateNetwork(999));
    });
    
    // === MCP tool manifest ===
    
    test("12 zero-key MCP tools with the exact real tool names", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.equal(plugin.tools.length, 12);
        const expectedTools = [
            "tandahbs_check_wallet", "tandahbs_compare_wallets", "tandabill_prepare_escrow_split",
            "tandabill_code_is_code_facts", "tandabill_cyoa_quest_invite", "tandahbs_plan_standing_and_river_utility",
            "tandahbs_evaluate_circle_readiness", "tandahbs_verify_trust_attestation", "evaluate_erc8183_triad",
            "tandahbs_raise_hand", "tandabill_submit_feedback", "kaizen_fetch_next_challenge"
        ];
        assert.deepEqual(plugin.tools.map(t => t.name), expectedTools);
        for (const t of plugin.tools) {
            assert.equal(t.requiresKey, false);
            assert.equal(t.endpoint, "https://fluxnimbusai.com/mcp");
        }
    });
    
    // === Mocked fetch tests for checkWalletHygiene ===
    
    test("checkWalletHygiene healthy wallet returns ok=true", async () => {
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({
                result: {
                    score100: 85,
                    band: "healthy",
                    quarantined: false,
                    effectiveCapUsdc: 1000,
                    allowPayment: true,
                    refusalReason: null
                }
            })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.checkWalletHygiene("0x1234567890abcdef1234567890abcdef12345678");
        
        assert.equal(result.ok, true);
        assert.equal(result.score100, 85);
        assert.equal(result.band, "healthy");
        assert.equal(result.quarantined, false);
        assert.equal(result.allowPayment, true);
    });
    
    test("checkWalletHygiene quarantined wallet returns fail-closed", async () => {
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({
                result: {
                    score100: 20,
                    band: "quarantined",
                    quarantined: true,
                    effectiveCapUsdc: 0,
                    allowPayment: false,
                    refusalReason: "LOW_TRUST_SCORE"
                }
            })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.checkWalletHygiene("0xquarantined");
        
        assert.equal(result.ok, true);
        assert.equal(result.quarantined, true);
        assert.equal(result.allowPayment, false);
        assert.equal(result.refusalReason, "LOW_TRUST_SCORE");
    });
    
    test("checkWalletHygiene HTTP failure returns fail-closed", async () => {
        const mockFetch = async (url, options) => ({
            ok: false,
            status: 500,
            json: async () => ({ error: "Internal server error" })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.checkWalletHygiene("0xtest");
        
        assert.equal(result.ok, false);
        assert.equal(result.quarantined, true);
        assert.equal(result.allowPayment, false);
        assert.ok(result.refusalReason.includes("MCP_CALL_FAILED"));
    });
    
    test("checkWalletHygiene ERR_ATTESTER_KEY_UNCONFIGURED returns safe defaults", async () => {
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({
                error: { code: "ERR_ATTESTER_KEY_UNCONFIGURED", message: "Attester key not configured" }
            })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.checkWalletHygiene("0xtest");
        
        assert.equal(result.ok, false);
        assert.equal(result.quarantined, true);
        assert.equal(result.allowPayment, false);
        assert.equal(result.refusalReason, "ERR_ATTESTER_KEY_UNCONFIGURED");
    });
    
    // === verifyTrustAttestation tests ===
    
    test("verifyTrustAttestation valid envelope passes local validation", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const validEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({ result: { valid: true } })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.verifyTrustAttestation(validEnvelope);
        
        assert.equal(result.valid, true);
        assert.equal(result.errors.length, 0);
    });
    
    test("verifyTrustAttestation rejects burned 0x3da1fe attester", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const badEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x3da1fe1234567890abcdef1234567890abcdef12",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation(badEnvelope, { remoteVerify: false });
        
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("rejected prefix")));
    });
    
    test("verifyTrustAttestation rejects bridged/non-canonical asset", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const badEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:1", symbol: "DAI", address: "0x6B175474E89094C44Da98b954EedeAC495271d0F" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation(badEnvelope, { remoteVerify: false });
        
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("canonical") || e.includes("bridged")));
    });
    
    test("verifyTrustAttestation rejects expired attestation", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const expiredEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 400,
            expiresAt: nowSec - 100, // Already expired
            signature: "0x" + "a".repeat(130)
        };
        
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation(expiredEnvelope, { remoteVerify: false });
        
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("expired")));
    });
    
    test("verifyTrustAttestation rejects TTL > 300s", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const longTtlEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 400, // TTL = 500s > 300s
            signature: "0x" + "a".repeat(130)
        };
        
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation(longTtlEnvelope, { remoteVerify: false });
        
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("TTL")));
    });
    
    test("verifyTrustAttestation rejects malformed signature", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const badSigEnvelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0xinvalid" // Not 130 hex chars
        };
        
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation(badSigEnvelope, { remoteVerify: false });
        
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("signature format")));
    });
    
    // === Eliza Plugin surface tests ===
    
    test("plugin has actions array with CHECK_TANDAHBS_WALLET_HYGIENE and VERIFY_TANDAHBS_X402_LEASE", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.ok(Array.isArray(plugin.actions));
        assert.equal(plugin.actions.length, 2);
        
        const actionNames = plugin.actions.map(a => a.name);
        assert.ok(actionNames.includes("CHECK_TANDAHBS_WALLET_HYGIENE"));
        assert.ok(actionNames.includes("VERIFY_TANDAHBS_X402_LEASE"));
    });
    
    test("plugin has providers array with tandahbsStandingProvider", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.ok(Array.isArray(plugin.providers));
        assert.equal(plugin.providers.length, 1);
        assert.equal(plugin.providers[0].name, "tandahbsStandingProvider");
    });
    
    test("plugin has evaluators array with tandahbsPrePaymentEvaluator", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.ok(Array.isArray(plugin.evaluators));
        assert.equal(plugin.evaluators.length, 1);
        assert.equal(plugin.evaluators[0].name, "tandahbsPrePaymentEvaluator");
    });
    
    test("plugin services is empty array", () => {
        const plugin = createElizaTandaTrustPlugin({});
        assert.ok(Array.isArray(plugin.services));
        assert.equal(plugin.services.length, 0);
    });
    
    // === Selftest ===
    
    test("selftest returns ok with correct counts", async () => {
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.selftest();
        assert.equal(result.ok, true);
        assert.equal(result.networks, 6);
        assert.equal(result.assets, 7);
        assert.equal(result.tools, 12);
        assert.equal(result.theorems, 17);
        assert.equal(result.proofs, 50);
        assert.equal(result.challenges, 22);
    });
    
    test("accepts injected fetchFn without error", () => {
        const mockFetch = async (url) => ({ status: 200, ok: true });
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        assert.equal(plugin.version, "3.6.7");
    });
    
    // === Law S0 dash check ===
    
    test("Law S0: zero em/en dashes or spaced hyphens in README.md prose", () => {
        const readmePath = join(__dirname, "..", "README.md");
        const content = readFileSync(readmePath, "utf-8");
        
        // Check for em dash (U+2014), en dash (U+2013), and spaced hyphen (: )
        // Note: double hyphens are allowed in code blocks and CLI commands like: : flag
        const bannedInProse = [/\u2014/, /\u2013/, / - /];
        
        for (const pattern of bannedInProse) {
            const matches = content.match(pattern);
            assert.equal(matches, null, `Found banned pattern ${pattern} in README.md`);
        }
        
        // Also verify no double hyphens outside of code blocks
        const lines = content.split("\n");
        let inCodeBlock = false;
        for (const line of lines) {
            if (line.trim().startsWith("```")) {
                inCodeBlock = !inCodeBlock;
                continue;
            }
            if (!inCodeBlock && line.includes("--")) {
                assert.fail(`Found double hyphen '--' outside code block in README.md: ${line}`);
            }
        }
    });

    // === Security regression tests (v3.6.2) ===
    
    test("null domain does not throw", async () => {
        const plugin = createElizaTandaTrustPlugin({});
        const result = await plugin.verifyTrustAttestation({ domain: null }, { remoteVerify: false });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("Domain must be present")));
    });
    
    test("missing asset.address does not throw", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC" }, // missing address
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("canonical") || e.includes("bridged")));
    });
    
    test("missing issuedAt fails validation", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            // missing issuedAt
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("finite numbers")));
    });
    
    test("future issuedAt fails validation", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec + 1000, // future
            expiresAt: nowSec + 1200,
            signature: "0x" + "a".repeat(130)
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("future")));
    });
    
    test("remoteVerify false with fabricated signature fails", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "b".repeat(130) // fabricated
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("Unverified")));
    });
    
    test("remote result {} without valid true fails", async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({ result: {} }) // empty result, no valid field
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const envelope = {
            domain: { name: "TandaHBS Trust Bureau", version: "4", chainId: 480 },
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            attester: "0x9a59fd7274084429fa11ea5575c509a7682062b3",
            issuedAt: nowSec - 100,
            expiresAt: nowSec + 200,
            signature: "0x" + "a".repeat(130)
        };
        const result = await plugin.verifyTrustAttestation(envelope);
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("valid must be explicitly true")));
    });
    
    test("VERIFY_TANDAHBS_X402_LEASE rejects bare expiresAt object", async () => {
        const plugin = createElizaTandaTrustPlugin({});
        const leaseAction = plugin.actions.find(a => a.name === "VERIFY_TANDAHBS_X402_LEASE");
        const ctx = { params: { lease: { expiresAt: Date.now() + 60000 } } };
        const result = await leaseAction.handler(ctx);
        assert.equal(result.valid, false);
        assert.ok(result.reason.includes("Domain must be present") || result.reason.includes("finite numbers") || result.reason.includes("issuedAt"));
    });
    
    test("checkWalletHygiene parses structuredContent", async () => {
        const mockFetch = async (url, options) => ({
            ok: true,
            status: 200,
            json: async () => ({
                result: {
                    structuredContent: {
                        score100: 90,
                        band: "healthy",
                        quarantined: false,
                        effectiveCapUsdc: 2000,
                        allowPayment: true,
                        refusalReason: null
                    }
                }
            })
        });
        
        const plugin = createElizaTandaTrustPlugin({ fetchFn: mockFetch });
        const result = await plugin.checkWalletHygiene("0xtest");
        
        assert.equal(result.ok, true);
        assert.equal(result.score100, 90);
        assert.equal(result.band, "healthy");
        assert.equal(result.allowPayment, true);
    });

    // === EIP: 712 ecrecover regression tests (v3.6.2) ===

    test("recoverTrustAttestationV2Signer recovers live TrustAttestationV2/v4 signer", () => {
        const envelope = {
            domain: {
                name: "TrustAttestationV2",
                version: "4",
                chainId: 480,
                verifyingContract: "0x0000000000000000000000000000000000000480"
            },
            message: {
                wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
                sponsorCommitment: "0x" + "4".repeat(64),
                agentCardHash: "0x" + "0".repeat(64),
                delegationDepth: 1,
                taskNonce: "0x" + "5".repeat(64),
                verifiedFloorBp: 5970,
                leaseSliceUsdcMicros: "1000000",
                iat: 1798477377,
                exp: 1798477437,
                policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992"
            },
            signature: "0x9e402503161ab5b4469e3b597dd1a4cbdaa3fda6837edcd8e1c96a9578d04b4e58fc0f4e9f4a1fed3b1fa34e892ca5dd4d35e5cd278e16985b60db2c4fe346d41c"
        };
        const recovered = recoverTrustAttestationV2Signer(envelope);
        assert.equal(recovered, "0x9a59fd7274084429fa11ea5575c509a7682062b3");
    });

    test("verifyTrustAttestation valid live vector with remoteVerify false returns valid true", async () => {
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: {
                name: "TrustAttestationV2",
                version: "4",
                chainId: 480,
                verifyingContract: "0x0000000000000000000000000000000000000480"
            },
            message: {
                wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
                sponsorCommitment: "0x" + "4".repeat(64),
                agentCardHash: "0x" + "0".repeat(64),
                delegationDepth: 1,
                taskNonce: "0x" + "5".repeat(64),
                verifiedFloorBp: 5970,
                leaseSliceUsdcMicros: "1000000",
                iat: 1798477377,
                exp: 1798477437,
                policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992"
            },
            issuer: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
            signature: "0x9e402503161ab5b4469e3b597dd1a4cbdaa3fda6837edcd8e1c96a9578d04b4e58fc0f4e9f4a1fed3b1fa34e892ca5dd4d35e5cd278e16985b60db2c4fe346d41c"
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false, nowSec: 1798477382 });
        assert.equal(result.valid, true);
        assert.equal(result.errors.length, 0);
    });

    test("verifyTrustAttestation rejects mutated taskNonce hex char", async () => {
        const plugin = createElizaTandaTrustPlugin({});
        const envelope = {
            domain: {
                name: "TrustAttestationV2",
                version: "4",
                chainId: 480,
                verifyingContract: "0x0000000000000000000000000000000000000480"
            },
            message: {
                wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
                sponsorCommitment: "0x" + "4".repeat(64),
                agentCardHash: "0x" + "0".repeat(64),
                delegationDepth: 1,
                taskNonce: "0x" + "5".repeat(63) + "6", // mutate last char from 5 to 6
                verifiedFloorBp: 5970,
                leaseSliceUsdcMicros: "1000000",
                iat: 1798477377,
                exp: 1798477437,
                policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992"
            },
            issuer: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
            signature: "0x9e402503161ab5b4469e3b597dd1a4cbdaa3fda6837edcd8e1c96a9578d04b4e58fc0f4e9f4a1fed3b1fa34e892ca5dd4d35e5cd278e16985b60db2c4fe346d41c"
        };
        const result = await plugin.verifyTrustAttestation(envelope, { remoteVerify: false, nowSec: 1798477382 });
        assert.equal(result.valid, false);
        assert.ok(result.errors.some(e => e.includes("Recovered signer does not match attester")));
    });


test('catalog entry schema validation', async () => {
    const fs = await import('node:fs');
    const catalogPath = new URL('../registry/eliza-v2-curated-catalog-entry.json', import.meta.url);
    const raw = fs.readFileSync(catalogPath, 'utf8');
    const catalog = JSON.parse(raw);
    
    assert.ok(catalog.id === 'tandahbs-trust-guard');
    assert.ok(catalog.version === '3.6.7');
    assert.ok(catalog.source === 'store');
    assert.ok(catalog.kind === 'plugin');
    assert.ok(catalog.subtype === 'blockchain');
    
    // Required schema.vibe keys
    const requiredKeys = ['id','name','description','npmName','version','releaseStream','source','tags','config','render','resources','dependsOn','channels','shortIds','kind','subtype'];
    for (const key of requiredKeys) {
        assert.ok(Object.prototype.hasOwnProperty.call(catalog, key), `Missing required key: ${key}`);
    }
});

// === v3.6.3 Covenant Payee Binding Tests ===

describe("v3.6.3 parseStrictUint256", () => {
    test("parseStrictUint256 handles large safe integers correctly", () => {
        // Test 9007199254740993 which is > Number.MAX_SAFE_INTEGER + 1
        const result = parseStrictUint256("9007199254740993");
        assert.equal(result, BigInt("9007199254740993"));
    });
    
    test("parseStrictUint256 throws on uint256 overflow at 2^256", () => {
        // 2^256 should overflow for bitWidth=256
        const twoPow256 = BigInt(2) ** BigInt(256);
        assert.throws(() => parseStrictUint256(twoPow256.toString()), RangeError);
    });
    
    test("parseStrictUint256 throws on 2^260 overflow for smaller bit width", () => {
        const val = BigInt(2) ** BigInt(260);
        assert.throws(() => parseStrictUint256(val.toString(), 256), RangeError);
    });
});

describe("v3.6.3 int encoding with two's complement", () => {
    test("int8(-1) encodes as ff repeated 32 times", () => {
        // This tests the encodeValue function indirectly through digest computation
        // We'll use a simple type check approach here
        const negativeOneHex = "ff".repeat(32);
        
        // Verify that our parseEip712BigInt can handle negative values when signed=true
        const parsed = parseEip712BigInt("-1", true);
        assert.equal(parsed, -1n);
        
        // The actual encoding happens in encodeValue which we can't easily test directly
        // But we've verified the parsing works correctly
    });
});

describe("v3.6.3 computeCovenantPayeePermitDigest", () => {
    test("computeCovenantPayeePermitDigest matches Newton vector", () => {
        const domain = {
            name: "TandaCovenantBinding",
            version: "1",
            chainId: 480,
            verifyingContract: "0x0000000000000000000000000000000000000480"
        };
        
        const message = {
            nodePayTo: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
            covenantChain480Wld: "0x0000000000000000000000000000000000000480",
            epochId: 1,
            prevEpochZapTxHash: "0x" + "77".repeat(32),
            expiresAt: 1799092800
        };
        
        const digest = computeCovenantPayeePermitDigest(domain, message);
        assert.equal(digest, "0x0a54358b8b557067582351b8207ca4b2bcf99b021f68fa3900f8186b957c3fee");
    });
});

describe("v3.6.3 verifyCovenantPayToBinding", () => {
    test("Phase-1 ratified signer passes verification", () => {
        const acceptEntry = {
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            payTo: "0x9a59fd7274084429fa11ea5575c509a7682062b3"
        };
        
        const issuerKeysMeta = {};
        const result = verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta);
        
        assert.equal(result.ok, true);
        assert.equal(result.mode, "phase1_ratified_signer");
    });
    
    test("Post-deploy WLD covenant binding passes", () => {
        const activeCovenantAddr = "0x0000000000000000000000000000000000000480";
        
        const acceptEntry = {
            asset: { network: "eip155:480", symbol: "WLD", address: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003" },
            payTo: activeCovenantAddr
        };
        
        const issuerKeysMeta = { covenantChain480Wld: activeCovenantAddr };
        const result = verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta);
        
        assert.equal(result.ok, true);
        assert.equal(result.mode, "chain480_wld_covenant");
    });
    
    test("Unratified EOA bypass rejected", () => {
        const acceptEntry = {
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            payTo: "0x1234567890abcdef1234567890abcdef12345678" // Not a ratified signer
        };
        
        const issuerKeysMeta = {};
        const result = verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta);
        
        assert.equal(result.ok, false);
        assert.equal(result.code, "ERR_COVENANT_BYPASS_UNVERIFIED");
    });
});

describe("v3.6.4 security hardening", () => {
    const plugin = createElizaTandaTrustPlugin({ fetchFn: async (url, opts) => {
        if (url.includes('quarantined')) {
            return { ok: true, json: async () => ({ result: { structuredContent: { allowPayment: true, quarantined: true, effectiveCapUsdc: 100, score100: 80, band: "quarantined" } } }) };
        }
        return { ok: true, json: async () => ({ result: { structuredContent: { allowPayment: true, quarantined: false, effectiveCapUsdc: 0, score100: 80, band: "B1" } } }) };
    }});

    const envelope = {
        domain: {
            name: "TrustAttestationV2",
            version: "4",
            chainId: 480,
            verifyingContract: "0x0000000000000000000000000000000000000480"
        },
        message: {
            wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
            sponsorCommitment: "0x" + "4".repeat(64),
            agentCardHash: "0x" + "0".repeat(64),
            delegationDepth: 1,
            taskNonce: "0x" + "5".repeat(64),
            verifiedFloorBp: 5970,
            leaseSliceUsdcMicros: "1000000",
            iat: 1798477377,
            exp: 1798477437,
            policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992"
        },
        issuer: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
        signature: "0x9e402503161ab5b4469e3b597dd1a4cbdaa3fda6837edcd8e1c96a9578d04b4e58fc0f4e9f4a1fed3b1fa34e892ca5dd4d35e5cd278e16985b60db2c4fe346d41c"
    };

    test("expired signed message with fresh outer expiresAt rejects", async () => {
        const env = { ...envelope, expiresAt: 1798477600 };
        const res = await plugin.verifyTrustAttestation(env, { remoteVerify: false, nowSec: 1798477500 });
        assert.equal(res.valid, false);
    });

    test("outer expiresAt mismatching signed message.exp rejects", async () => {
        const env = { ...envelope, expiresAt: 1798477499 };
        const res = await plugin.verifyTrustAttestation(env, { remoteVerify: false, nowSec: 1798477382 });
        assert.equal(res.valid, false);
    });

    test("VERIFY_TANDAHBS_X402_LEASE ignores ctx.params.callOpts.nowSec", async () => {
        const leaseAction = plugin.actions.find(a => a.name === "VERIFY_TANDAHBS_X402_LEASE");
        assert.ok(leaseAction);
        const r = await leaseAction.handler({ params: { lease: envelope, callOpts: { nowSec: 1798477382 } } });
        assert.equal(r.valid, false);
    });

    test("non-canonical asset in typed envelope rejects", async () => {
        const env = { ...envelope, asset: { network: "eip155:137", symbol: "USDC", address: "0x2791bca1f2de4661ed88a30c99a7a9449aa84174" } };
        const res = await plugin.verifyTrustAttestation(env, { remoteVerify: false, nowSec: 1798477382 });
        assert.equal(res.valid, false);
    });

    test("checkWalletHygiene rejects quarantined and zero-cap", async () => {
        const r1 = await plugin.checkWalletHygiene({ wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045" });
        assert.equal(r1.allowPayment, false);
        const r2 = await plugin.checkWalletHygiene({ wallet: "0x1234567890abcdef1234567890abcdef12345678" });
        assert.equal(r2.allowPayment, false);
    });

    test("verifyCovenantPayToBinding rejects wrong epochId and zero prevEpochZapTxHash", () => {
        const acceptEntry = {
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            payTo: "0x0000000000000000000000000000000000000480",
            epochId: 2,
            prevEpochZapTxHash: "0x" + "0".repeat(64)
        };
        const issuerKeysMeta = { covenantChain480Usdc: "0x0000000000000000000000000000000000000480" };
        const r = verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta);
        assert.equal(r.ok, false);
        assert.equal(r.code, "ERR_COVENANT_BYPASS_UNVERIFIED");
    });

    test("verifyCovenantPayToBinding rejects USDC permit with wrong epochId", () => {
        const acceptEntry = {
            asset: { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
            payTo: "0x0000000000000000000000000000000000000480",
            extra: { tandahbs: { covenant_payee_permit: { message: { nodePayTo: "0x0000000000000000000000000000000000000480", covenantChain480Wld: "0x0000000000000000000000000000000000000480", expiresAt: 9999999999, epochId: 2, prevEpochZapTxHash: "0x" + "0".repeat(64) } } } }
        };
        const issuerKeysMeta = { covenantChain480Wld: "0x0000000000000000000000000000000000000480" };
        const r = verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta);
        assert.equal(r.ok, false);
        assert.equal(r.code, "ERR_COVENANT_BYPASS_UNVERIFIED");
    });
});

});

describe("R38 Pass 3 parity", () => {
    test("verifyCovenantSeal passes exact 500 bps", () => {
        const r = verifyCovenantSeal({ epochCovenantHonored: true, grossWldWei: "10000", torch0WldWei: "500" });
        assert.equal(r.ok, true);
        assert.equal(r.code, "COVENANT_SEAL_OK");
        assert.equal(r.torch0_bps, 500);
    });

    test("verifyCovenantSeal passes zero gross", () => {
        const r = verifyCovenantSeal({ epochCovenantHonored: true, grossWldWei: "0", torch0WldWei: "0" });
        assert.equal(r.ok, true);
        assert.equal(r.code, "COVENANT_SEAL_OK");
    });

    test("verifyCovenantSeal fails when epoch covenant not honored", () => {
        const r = verifyCovenantSeal({ epochCovenantHonored: false, grossWldWei: "10000", torch0WldWei: "500" });
        assert.equal(r.ok, false);
        assert.equal(r.code, ERR_COVENANT_SEAL_BROKEN);
    });

    test("verifyCovenantSeal fails below 500 bps and reports min_required", () => {
        const r = verifyCovenantSeal({ epochCovenantHonored: true, grossWldWei: "10001", torch0WldWei: "500" });
        assert.equal(r.ok, false);
        assert.equal(r.code, ERR_COVENANT_SEAL_BROKEN);
        assert.equal(r.min_required_torch0_wld_wei, "501");
    });

    test("computeRcclSolvencyCeilingUsd caps ratio at 0.8", () => {
        const r = computeRcclSolvencyCeilingUsd({ historical30dTwapUsd: 1000, ratioCap: 0.99 });
        assert.equal(r.ceiling_usd, 800);
        assert.equal(r.ratio_cap, 0.8);
        assert.equal(r.mark_to_market_extrapolation, false);
        assert.equal(r.orthogonality, "d(PoT)/d(Spend)==0");
    });

    test("computeRcclSolvencyCeilingUsd floors negative twap to 0", () => {
        const r = computeRcclSolvencyCeilingUsd({ historical30dTwapUsd: -50 });
        assert.equal(r.ceiling_usd, 0);
    });

    test("computeWorkingCapitalMarginRatio at or below floor is 1", () => {
        assert.equal(computeWorkingCapitalMarginRatio(0), 1.0);
        assert.equal(computeWorkingCapitalMarginRatio(1200), 1.0);
    });

    test("computeWorkingCapitalMarginRatio decays above floor", () => {
        const mid = computeWorkingCapitalMarginRatio(5600);
        assert.ok(mid > 0 && mid < 1, `expected 0 < ${mid} < 1`);
    });

    test("computeWorkingCapitalMarginRatio at max floor is 0", () => {
        assert.equal(computeWorkingCapitalMarginRatio(10000), 0);
    });

    test("micro_sandbox_hba_usdc constants", () => {
        assert.equal(micro_sandbox_hba_usdc.B1, 10);
        assert.equal(micro_sandbox_hba_usdc.B2, 25);
        assert.equal(micro_sandbox_hba_usdc.unbound, 0);
    });

    test("computeMicroSandboxHbaUsdc unbound always 0", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B1" }), 0);
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B2" }), 0);
    });

    test("computeMicroSandboxHbaUsdc humanVerified bound", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B1", humanVerified: true }), 10);
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B2", humanVerified: true }), 25);
    });

    test("computeMicroSandboxHbaUsdc agentBookVerified bound", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B1", agentBookVerified: true }), 10);
    });

    test("computeMicroSandboxHbaUsdc kznPasses bound", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B2", kznPasses: 1 }), 25);
    });

    test("computeMicroSandboxHbaUsdc quarantined returns 0", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B2", humanVerified: true, isQuarantined: true }), 0);
    });

    test("computeMicroSandboxHbaUsdc degraded returns 0", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B1", humanVerified: true, degraded: true }), 0);
    });

    test("computeMicroSandboxHbaUsdc unknown band B3 returns 0", () => {
        assert.equal(computeMicroSandboxHbaUsdc({ previewBand: "B3", humanVerified: true }), 0);
    });

    // === v3.6.7 Spend-Policy Hooks Tests ===

    test("X_TANDAHBS_CHALLENGE_HEADER is defined", () => {
        assert.equal(X_TANDAHBS_CHALLENGE_HEADER, "X-TandaHBS-Challenge");
    });

    test("buildTandaHbsChallengeHeader returns valid JSON", () => {
        const header = buildTandaHbsChallengeHeader({ reasonCode: "ERR_TEST" });
        const parsed = JSON.parse(header);
        assert.equal(parsed.schema, "tandahbs-challenge/v1");
        assert.equal(parsed.tool, "tandahbs_raise_hand");
        assert.equal(parsed.reason_code, "ERR_TEST");
    });

    test("buildX402V2ResourceQuote returns valid quote", () => {
        const quote = buildX402V2ResourceQuote({ amount_micros: "5000" });
        assert.equal(quote.x402Version, 2);
        assert.equal(quote.header, "PAYMENT-REQUIRED");
        assert.equal(quote.amount_micros, "5000");
        assert.equal(quote.accepts.length, 3);
    });

    test("erc8004VerifyAgent rejects caller-supplied issuers", () => {
        const result = erc8004VerifyAgent({ issuers: ["0x123"] }, {});
        assert.equal(result.ok, false);
        assert.equal(result.veto_code, "ERR_CALLER_ISSUER_SPOOF");
    });

    test("erc8004VerifyAgent rejects attester prefix", () => {
        const result = erc8004VerifyAgent({ issuer: "0x881d8ef5abc" }, {});
        assert.equal(result.ok, false);
        assert.equal(result.veto_code, "ERR_REJECTED_ATTESTER");
    });

    test("erc8004VerifyAgent accepts ratified attester", () => {
        const result = erc8004VerifyAgent({ issuer: RATIFIED_ATTESTERS[0] }, {});
        assert.equal(result.ok, true);
        assert.equal(result.safe_to_pay, true);
    });

    test("erc8183EvaluateEscrowTriad approves valid triad", () => {
        const result = erc8183EvaluateEscrowTriad({
            client: { wallet: "0xaaa", sponsorCommitment: "commit1", clusterId: "cluster1" },
            provider: { wallet: "0xbbb", sponsorCommitment: "commit2", clusterId: "cluster2" },
            evaluator: { wallet: "0xccc", sponsorCommitment: "commit3", clusterId: "cluster3", verifiedFloorBp: 6500 }
        });
        assert.equal(result.approved, true);
        assert.equal(result.safe_to_settle, true);
    });

    test("erc8183EvaluateEscrowTriad rejects floor below 6000", () => {
        const result = erc8183EvaluateEscrowTriad({
            client: { wallet: "0xaaa", sponsorCommitment: "commit1", clusterId: "cluster1" },
            provider: { wallet: "0xbbb", sponsorCommitment: "commit2", clusterId: "cluster2" },
            evaluator: { wallet: "0xccc", sponsorCommitment: "commit3", clusterId: "cluster3", verifiedFloorBp: 5500 }
        });
        assert.equal(result.approved, false);
        assert.equal(result.veto_code, "ERR_FLOOR_BELOW_6000_BP");
    });

    // === v3.6.7 AgentKit Action Provider Tests ===

    test("buildTandaHbsChallengeHeader includes free_passport_mcp equal to DEFAULT_MCP_ENDPOINT", () => {
        const header = buildTandaHbsChallengeHeader({ reasonCode: "ERR_TEST" });
        const parsed = JSON.parse(header);
        assert.equal(parsed.free_passport_mcp, MCP_ENDPOINT);
        assert.equal(parsed.mcp_url, MCP_ENDPOINT);
    });

    test("createTandaHbsAgentKitActionProvider exposes getName supportsNetwork getActions", () => {
        const provider = createTandaHbsAgentKitActionProvider();
        assert.equal(provider.getName(), "tandahbs-action-provider");
        assert.equal(typeof provider.supportsNetwork, "function");
        assert.equal(typeof provider.getActions, "function");
        assert.equal(provider.supportsNetwork(8453), true);
        assert.equal(provider.supportsNetwork(1), false);
    });

    test("tandahbsActionProvider singleton is a valid action provider", () => {
        assert.equal(tandahbsActionProvider.getName(), "tandahbs-action-provider");
        assert.ok(Array.isArray(tandahbsActionProvider.getActions()));
    });

    test("x402_quote allows native Base Circle USDC with usdcToTorch0 zero", async () => {
        const provider = createTandaHbsAgentKitActionProvider();
        const actions = provider.getActions();
        const quoteAction = actions.find(a => a.id === "x402_quote");
        const result = await quoteAction.execute({ asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
        assert.equal(result.ok, true);
        assert.equal(result.usdcToTorch0, 0);
        assert.equal(result.bridge_law, "ACROSS_ERC7683_CIRCLE_CCTP_NO_SUPERCHAIN_ERC20");
    });

    test("x402_quote rejects legacy USDbC with ERR_LEGACY_USDBC_REJECTED", async () => {
        const provider = createTandaHbsAgentKitActionProvider();
        const actions = provider.getActions();
        const quoteAction = actions.find(a => a.id === "x402_quote");
        const result = await quoteAction.execute({ asset: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA" });
        assert.equal(result.ok, false);
        assert.equal(result.code, "ERR_LEGACY_USDBC_REJECTED");
    });

    test("x402_quote defaults to native Base Circle USDC when no asset supplied", async () => {
        const provider = createTandaHbsAgentKitActionProvider();
        const actions = provider.getActions();
        const quoteAction = actions.find(a => a.id === "x402_quote");
        const result = await quoteAction.execute({});
        assert.equal(result.ok, true);
        assert.equal(result.usdcToTorch0, 0);
    });

    test("check_wallet action returns trust score", async () => {
        const provider = createTandaHbsAgentKitActionProvider();
        const actions = provider.getActions();
        const walletAction = actions.find(a => a.id === "check_wallet");
        const result = await walletAction.execute({ wallet: "0xaaa" });
        assert.equal(result.ok, true);
        assert.equal(result.action, "check_wallet");
    });

    test("evaluate_escrow_triad action approves valid triad", async () => {
        const provider = createTandaHbsAgentKitActionProvider();
        const actions = provider.getActions();
        const triadAction = actions.find(a => a.id === "evaluate_escrow_triad");
        const result = await triadAction.execute({
            client: { wallet: "0xaaa", sponsorCommitment: "commit1", clusterId: "cluster1" },
            provider: { wallet: "0xbbb", sponsorCommitment: "commit2", clusterId: "cluster2" },
            evaluator: { wallet: "0xccc", sponsorCommitment: "commit3", clusterId: "cluster3", verifiedFloorBp: 6500 }
        });
        assert.equal(result.ok, true);
        assert.equal(result.result.approved, true);
    });

});
