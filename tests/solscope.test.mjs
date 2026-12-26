import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  encodeBase58,
  decodeBase58,
  isValidSolanaAddress,
  base64ToBytes,
  bytesToBase64,
} from "../js/base58.js";
import {
  auditParsedMint,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from "../js/token-audit.js";
import {
  decodeSolanaTransaction,
  encodeLegacyTransaction,
  getWireTransactionSpecimens,
} from "../js/tx-decoder.js";
import { summarizePriorityFees } from "../js/fee-telemetry.js";
import {
  validateCustomRpcUrl,
  fetchMintBundle,
  fetchNetworkFeeTelemetry,
} from "../js/solana-rpc.js";
import { buildMintAuditMarkdown } from "../js/app.js";
import { createStaticServer } from "../scripts/serve.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("SolScope Base58 & Solana Address Validation", () => {
  it("round-trips 32-byte Solana public keys and validates addresses strictly", () => {
    const pyusd = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
    const decoded = decodeBase58(pyusd);
    assert.equal(decoded.length, 32);
    assert.equal(encodeBase58(decoded), pyusd);
    assert.equal(isValidSolanaAddress(pyusd), true);
    assert.equal(isValidSolanaAddress("11111111111111111111111111111111"), true);

    assert.equal(isValidSolanaAddress("0OIl_invalid_chars"), false);
    assert.equal(isValidSolanaAddress("short"), false);
    assert.equal(isValidSolanaAddress(""), false);

    const b64 = bytesToBase64(decoded);
    assert.deepEqual(base64ToBytes(b64), decoded);
  });
});

describe("SolScope SPL & Token-2022 Deterministic Security Auditor", () => {
  it("detects Token-2022 Permanent Delegate, Transfer Fee, Transfer Hook, and Frozen default state", () => {
    const res = auditParsedMint({
      mintAddress: "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
      rpcUrl: "https://solana-rpc.publicnode.com",
      slot: 486020669,
      latencyMs: 142,
      account: {
        owner: TOKEN_2022_PROGRAM_ID,
        data: {
          parsed: {
            type: "mint",
            info: {
              decimals: 6,
              supply: "704861693128486",
              isInitialized: true,
              mintAuthority: "MintAuth11111111111111111111111111111111111",
              freezeAuthority: "FreezeAuth111111111111111111111111111111111",
              extensions: [
                { extension: "permanentDelegate", state: { delegate: "PermDel111111111111111111111111111111111111" } },
                {
                  extension: "transferFeeConfig",
                  state: {
                    transferFeeConfigAuthority: "FeeAuth111111111111111111111111111111111111",
                    newerTransferFee: { transferFeeBasisPoints: 500, maximumFee: "1000000" },
                  },
                },
                {
                  extension: "transferHook",
                  state: {
                    authority: "HookAuth11111111111111111111111111111111111",
                    programId: "HookProg11111111111111111111111111111111111",
                  },
                },
                { extension: "defaultAccountState", state: { accountState: "frozen" } },
                { extension: "confidentialTransferMint", state: { autoApproveNewAccounts: false, auditorElgamalPubkey: null } },
                { extension: "tokenMetadata", state: { name: "Test Token-2022", symbol: "T22" } },
              ],
            },
          },
        },
      },
    });

    assert.equal(res.ok, true);
    assert.equal(res.isToken2022, true);
    assert.equal(res.verdict, "CRITICAL CONTROLS");
    const ids = new Set(res.findings.map((f) => f.id));
    for (const reqId of ["SOL-01", "SOL-02", "SOL-03", "SOL-04", "SOL-05", "SOL-06", "SOL-09"]) {
      assert.ok(ids.has(reqId), `Expected rule ${reqId}`);
    }

    const md = buildMintAuditMarkdown(res);
    assert.ok(md.includes("SOL-03"));
    assert.ok(md.includes("CRITICAL CONTROLS"));
  });

  it("scores a clean revoked classic SPL token with distributed holders as LOW RISK (100/100)", () => {
    const res = auditParsedMint({
      mintAddress: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
      rpcUrl: "https://solana-rpc.publicnode.com",
      slot: 486020700,
      latencyMs: 95,
      account: {
        owner: SPL_TOKEN_PROGRAM_ID,
        data: {
          parsed: {
            type: "mint",
            info: {
              decimals: 5,
              supply: "100000000000",
              isInitialized: true,
              mintAuthority: null,
              freezeAuthority: null,
            },
          },
        },
      },
      largestAccounts: [
        { address: "H1", amount: "5000000000" },
        { address: "H2", amount: "4000000000" },
      ],
    });
    assert.equal(res.ok, true);
    assert.equal(res.safetyScore, 100);
    assert.equal(res.verdict, "LOW RISK");
    assert.equal(res.top1Pct, 5);
    assert.equal(res.top5Pct, 9);
  });

  it("rejects non-SPL accounts cleanly and treats revoked null permanentDelegate without CRITICAL penalty", () => {
    const res = auditParsedMint({
      mintAddress: "11111111111111111111111111111111",
      account: { owner: "11111111111111111111111111111111", data: {} },
    });
    assert.equal(res.ok, false);

    const revokedPerm = auditParsedMint({
      mintAddress: "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
      account: {
        owner: TOKEN_2022_PROGRAM_ID,
        data: {
          parsed: {
            type: "mint",
            info: {
              decimals: 6,
              supply: "1000000",
              isInitialized: true,
              mintAuthority: null,
              freezeAuthority: null,
              extensions: [{ extension: "permanentDelegate", state: { delegate: null } }],
            },
          },
        },
      },
    });
    assert.equal(revokedPerm.ok, true);
    assert.equal(revokedPerm.safetyScore, 100);
    assert.equal(revokedPerm.verdict, "LOW RISK");
  });
});

describe("SolScope Raw Binary Wire Transaction & Blink Firewall", () => {
  it("decodes Safe Payment Blink, SPL Approve Fee Spike, and SetAuthority/Assign Drainer specimens accurately", () => {
    const specs = getWireTransactionSpecimens();
    assert.equal(specs.length, 3);

    const safeRes = decodeSolanaTransaction(specs[0].base64);
    assert.equal(safeRes.ok, true);
    assert.equal(safeRes.verdict, "ALLOW · SAFE");
    assert.equal(safeRes.instructions.length, 4);
    assert.equal(safeRes.computeUnitLimit, 200_000);
    assert.equal(safeRes.microLamportsPerCu, 25_000);
    assert.equal(safeRes.totalFeeLamports, 10_000); // 5000 base + 5000 priority
    assert.ok(safeRes.instructions[3].summary.includes("SolScope verified Blink tip"));

    const approveRes = decodeSolanaTransaction(specs[1].base64);
    assert.equal(approveRes.ok, true);
    assert.equal(approveRes.verdict, "WARN · HIGH RISK");
    assert.ok(approveRes.alerts.some((a) => a.ruleId === "TX-HIGH-01"));
    assert.ok(approveRes.alerts.some((a) => a.ruleId === "TX-MED-01"));

    const drainerRes = decodeSolanaTransaction(specs[2].base64);
    assert.equal(drainerRes.ok, true);
    assert.equal(drainerRes.verdict, "BLOCK · CRITICAL");
    assert.ok(drainerRes.alerts.some((a) => a.ruleId === "TX-CRIT-01"));
    assert.ok(drainerRes.alerts.some((a) => a.ruleId === "TX-CRIT-02"));
    assert.ok(drainerRes.alerts.some((a) => a.ruleId === "TX-HIGH-02"));
  });

  it("flags ApproveChecked, AssignWithSeed, BurnChecked, opaque programs, SetComputeUnitLimit(0), and truncated SetAuthority", () => {
    const payer = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
    const acct = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
    const attacker = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
    const blockhash = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
    const tokenProg = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
    const sysProg = "11111111111111111111111111111111";
    const cbProg = "ComputeBudget111111111111111111111111111111";

    // 1. Token.ApproveChecked (disc 13) -> WARN · HIGH RISK (TX-HIGH-03)
    const approveCheckedTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [acct, attacker, tokenProg],
      recentBlockhash: blockhash,
      instructions: [{ programId: tokenProg, accountPubkeys: [acct, acct, attacker, payer], data: [13, 1, 0, 0, 0, 0, 0, 0, 0, 6] }],
    });
    const acRes = decodeSolanaTransaction(approveCheckedTx);
    assert.equal(acRes.ok, true);
    assert.equal(acRes.verdict, "WARN · HIGH RISK");
    assert.ok(acRes.alerts.some((a) => a.ruleId === "TX-HIGH-03"));

    // 2. Opaque unknown program -> CAUTION (never ALLOW · SAFE)
    const opaqueTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [attacker],
      recentBlockhash: blockhash,
      instructions: [{ programId: attacker, accountPubkeys: [payer], data: [9, 9, 9] }],
    });
    const opRes = decodeSolanaTransaction(opaqueTx);
    assert.equal(opRes.ok, true);
    assert.equal(opRes.verdict, "CAUTION");
    assert.ok(opRes.alerts.length >= 1);

    // 3. System.AssignWithSeed (disc 10) -> BLOCK · CRITICAL (TX-CRIT-03)
    const assignSeedTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [sysProg],
      recentBlockhash: blockhash,
      instructions: [{ programId: sysProg, accountPubkeys: [payer], data: [10, 0, 0, 0, 1, 2, 3] }],
    });
    const asRes = decodeSolanaTransaction(assignSeedTx);
    assert.equal(asRes.ok, true);
    assert.equal(asRes.verdict, "BLOCK · CRITICAL");
    assert.ok(asRes.alerts.some((a) => a.ruleId === "TX-CRIT-03"));

    // 4. Truncated SetAuthority ([6, 2, 1, 5, 5]) must NOT say "None (Revoke)"
    const truncSetAuthTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [acct, tokenProg],
      recentBlockhash: blockhash,
      instructions: [{ programId: tokenProg, accountPubkeys: [acct, payer], data: [6, 2, 1, 5, 5] }],
    });
    const trRes = decodeSolanaTransaction(truncSetAuthTx);
    assert.equal(trRes.ok, true);
    assert.equal(trRes.verdict, "BLOCK · CRITICAL");
    assert.ok(trRes.instructions[0].summary.includes("Malformed / Truncated Authority Payload"));
    assert.equal(trRes.instructions[0].summary.includes("None (Revoke)"), false);

    // 5. Valid SetAuthority revoke ([6, 2, 0]) reports "None (Revoke)" + SetComputeUnitLimit(0) sets 0 + BurnChecked (disc 14) -> CAUTION
    const revokeAndZeroCuTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [acct, tokenProg, cbProg],
      recentBlockhash: blockhash,
      instructions: [
        { programId: cbProg, accountPubkeys: [], data: [2, 0, 0, 0, 0] },
        { programId: tokenProg, accountPubkeys: [acct, payer], data: [6, 2, 0] },
      ],
    });
    const rzRes = decodeSolanaTransaction(revokeAndZeroCuTx);
    assert.equal(rzRes.ok, true);
    assert.equal(rzRes.computeUnitLimit, 0);
    assert.ok(rzRes.instructions[1].summary.includes("None (Revoke)"));

    const burnCheckedTx = encodeLegacyTransaction({
      feePayer: payer,
      accounts: [acct, tokenProg],
      recentBlockhash: blockhash,
      instructions: [{ programId: tokenProg, accountPubkeys: [acct, acct, payer], data: [14, 10, 0, 0, 0, 0, 0, 0, 0, 6] }],
    });
    const bcRes = decodeSolanaTransaction(burnCheckedTx);
    assert.equal(bcRes.ok, true);
    assert.equal(bcRes.verdict, "CAUTION");
    assert.ok(bcRes.instructions[0].action.includes("BurnChecked"));
  });

  it("rejects truncated Versioned (v0) ALT index arrays, >u16 compact-u16, and malformed Base64 inputs gracefully", () => {
    assert.equal(decodeSolanaTransaction("not-base64!!!").ok, false);
    assert.equal(decodeSolanaTransaction("AAAA").ok, false);

    // Invalid 3-byte compact-u16 exceeding u16 range (3rd byte 0x04 > 0x03)
    const badCompact = new Uint8Array(80);
    badCompact[0] = 0x80;
    badCompact[1] = 0x80;
    badCompact[2] = 0x04;
    const bcU16 = decodeSolanaTransaction(bytesToBase64(badCompact));
    assert.equal(bcU16.ok, false);
    assert.ok(bcU16.reason.includes("compact-u16"));

    // Build a v0 transaction whose ALT table declares readonlyCount=5 with 0 trailing bytes
    const payer = decodeBase58("7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU");
    const blockhash = decodeBase58("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi");
    const altKey = decodeBase58("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM");
    const rawV0 = [
      1, ...new Array(64).fill(0), // 1 signature
      0x80, // v0 message prefix
      1, 0, 0, // header
      1, ...payer, // 1 account key
      ...blockhash, // blockhash
      0, // 0 instructions
      1, ...altKey, 0, 5, // 1 ALT: writableCount=0, readonlyCount=5 (missing 5 bytes!)
    ];
    const truncV0B64 = bytesToBase64(new Uint8Array(rawV0));
    const v0Res = decodeSolanaTransaction(truncV0B64);
    assert.equal(v0Res.ok, false);
    assert.ok(v0Res.reason.includes("Truncated ALT"));
  });
});

describe("SolScope RPC Client Single-Call & Batch Hygiene", () => {
  it("validates custom RPC URLs strictly (HTTPS or http://localhost only; blocks javascript:)", () => {
    assert.equal(validateCustomRpcUrl("https://solana-rpc.publicnode.com").ok, true);
    assert.equal(validateCustomRpcUrl("http://127.0.0.1:8899").ok, true);
    assert.equal(validateCustomRpcUrl("http://[::1]:8899").ok, true);
    assert.equal(validateCustomRpcUrl("javascript://localhost/alert(1)").ok, false);
    assert.equal(validateCustomRpcUrl("file://localhost/etc/passwd").ok, false);
    assert.equal(validateCustomRpcUrl("http://insecure.example.com").ok, false);
    assert.equal(validateCustomRpcUrl("not-a-url").ok, false);
  });

  it("fetches mint state in 1 single getAccountInfo RPC call and extracts context.slot", async () => {
    const seen = [];
    const mockFetch = async (_url, init) => {
      const body = JSON.parse(init.body);
      seen.push(body);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          jsonrpc: "2.0",
          id: 1,
          result: {
            context: { slot: 486099111 },
            value: {
              owner: TOKEN_2022_PROGRAM_ID,
              data: { parsed: { type: "mint", info: { decimals: 6, supply: "1000000" } } },
            },
          },
        }),
      };
    };

    const bundle = await fetchMintBundle("https://rpc.example.test", "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", {
      fetchImpl: mockFetch,
    });
    assert.equal(bundle.ok, true);
    assert.equal(bundle.slot, 486099111);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].method, "getAccountInfo");
  });

  it("fetches priority fees and rent exemptions in 1 single JSON-RPC 2.0 batch POST", async () => {
    let batchCount = 0;
    const mockFetch = async (_url, init) => {
      batchCount += 1;
      const body = JSON.parse(init.body);
      assert.ok(Array.isArray(body) && body.length === 3);
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            jsonrpc: "2.0",
            id: 1,
            result: [
              { slot: 486100001, prioritizationFee: 10000 },
              { slot: 486100002, prioritizationFee: 50000 },
            ],
          },
          { jsonrpc: "2.0", id: 2, result: 2039280 },
          { jsonrpc: "2.0", id: 3, result: 1461600 },
        ],
      };
    };

    const tel = await fetchNetworkFeeTelemetry("https://rpc.example.test", {
      fetchImpl: mockFetch,
      probeAccounts: ["So11111111111111111111111111111111111111112"],
    });
    assert.equal(tel.ok, true);
    assert.equal(batchCount, 1);
    assert.equal(tel.slot, 486100002);
    assert.equal(tel.rentTokenAccountLamports, 2039280);
    assert.equal(tel.rentMintAccountLamports, 1461600);
  });
});

describe("SolScope Priority Fee Percentile Telemetry & Hardened Static Server", () => {
  it("computes accurate p25/p50/p75/p90/max percentiles and total lamport fees", () => {
    const sample = Array.from({ length: 20 }, (_, i) => ({
      slot: 500000 + i,
      prioritizationFee: (i + 1) * 10_000,
    }));
    const sum = summarizePriorityFees(sample, 200_000);
    assert.equal(sum.sampleSlots, 20);
    assert.equal(sum.nonZeroSlots, 20);
    assert.equal(sum.max, 200_000);
    assert.ok(sum.p50 >= 90_000 && sum.p50 <= 110_000);
    assert.ok(sum.p90 >= 170_000 && sum.p90 <= 190_000);
    assert.equal(sum.recommendedStandardLamports, 5000 + Math.ceil((200_000 * sum.p50) / 1_000_000));
  });

  let server;
  let baseUrl;

  before(async () => {
    server = createStaticServer(ROOT);
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((r) => server.close(r));
  });

  it("serves index.html and blocks case-insensitive internal paths and protocol-relative // URLs", async () => {
    const rawReq = (rawPath) =>
      new Promise((resolve, reject) => {
        const u = new URL(baseUrl);
        const req = http.request({ hostname: u.hostname, port: u.port, path: rawPath, method: "GET" }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on("error", reject);
        req.end();
      });

    assert.equal(await rawReq("/"), 200);
    for (const blocked of [
      "/package.json",
      "/PACKAGE.JSON",
      "//package.json",
      "/.env",
      "/.git/config",
      "/%2e%2e/secret",
      "/index.html%00.js",
      "/TESTS/solscope.test.mjs",
      "/SCRIPTS/serve.mjs",
    ]) {
      const code = await rawReq(blocked);
      assert.ok(code === 400 || code === 403 || code === 404, `Expected rejection for ${blocked}, got ${code}`);
    }
  });
});
