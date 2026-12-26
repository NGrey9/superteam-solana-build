# SolScope — Live Solana Token-2022 Extension Auditor & Raw Transaction Pre-Flight Firewall

> Built for **Superteam Vietnam — Build Station: Winter Challenge** (`Transfer Builder` Seat · `$10,000 USDC` Hackathon + `1,000 USDC` Race Updates) — 100% browser-native, `$0.00` RPC cost, zero private keys requested, bilingual **English / Tiếng Việt (`EN / VI`)**.

## What SolScope Solves on Solana
1. **Token-2022 Hidden Authority Traps (`SOL-01` – `SOL-09`):** Connects **live** to Solana Mainnet-Beta (`solana-rpc.publicnode.com`) and Devnet (`api.devnet.solana.com`) via single-call JSON-RPC 2.0 `getAccountInfo(mint, { encoding: "jsonParsed" })` to inspect real SPL & Token-2022 mints (such as live **PYUSD Token-2022**, **USDC**, **BONK**, **JUP**, and **Devnet PYUSD/USDC**). Surfaces **Permanent Delegate**, **Transfer Fee (`bps` & `maxFee`)**, **Transfer Hook CPI programs**, **Default Account State: Frozen**, **Mint/Freeze Authorities**, **Mint Close Authority**, **Top-5 Holder Concentration**, and **Confidential Transfers (`SOL-09`)** with a deterministic `0–100` Safety Score and 1-click **Export Audit (`.md`)**.
2. **Binary Wire Transaction & Solana Blink Pre-Flight Firewall:** Pure zero-dependency binary wire decoder (`js/tx-decoder.js`) supporting **both Legacy and Versioned (`v0`, `0x80` + Address Lookup Tables)** Base64 transactions right in the browser before wallet signing. Detects **`Token.SetAuthority` takeovers (`TX-CRIT-01`)**, **`System.Assign` owner hijacks (`TX-CRIT-02`)**, **`Token.Approve` delegate spend grants (`TX-HIGH-01`)**, **`CloseAccount` rent sweeps (`TX-HIGH-02`)**, and **Priority Fee spikes (`TX-MED-01`)** — plus optional 1-click live `simulateTransaction` RPC preflight (`$0`, no signature required).
3. **Live Solana Priority Fee Percentiles & Rent-Exemption Telemetry:** Queries live `getRecentPrioritizationFees` (`150` recent slots across contended Mainnet `WSOL + USDC` write-locked accounts or Devnet global slots) + `getMinimumBalanceForRentExemption` (`165B` Token Account & `82B` Mint Account) in a **single JSON-RPC 2.0 batch POST** to plot an SVG `log₁₀` recent-slot fee histogram with a `p90` threshold line and compute exact lamport/SOL execution costs for any Compute Unit budget (`20k – 1M CU`).

## Quick Start (Zero Dependencies — Node.js 22+)
```bash
# Run locally
npm run serve
# Open http://127.0.0.1:8099/

# Run full automated test suite (12/12 tests)
npm test
```

## Architecture
- `js/base58.js` — Pure Base58 & Base64 codecs + strict 32-byte Solana address validator.
- `js/solana-rpc.js` — Browser CORS JSON-RPC 2.0 client with single-call `getAccountInfo` (`context.slot`), JSON-RPC batching (`getRecentPrioritizationFees` + `getMinimumBalanceForRentExemption`), optional `fetchLargestHolders`, and `simulateTransaction`.
- `js/token-audit.js` — Deterministic `SOL-01..SOL-09` SPL & Token-2022 security scoring engine.
- `js/tx-decoder.js` — Pure binary Solana wire transaction decoder & Legacy wire specimen encoder.
- `js/fee-telemetry.js` — Priority fee percentile engine (`p25 / p50 / p75 / p90 / activeMedian / max`).
- `js/charts.js` — Pure SVG circular safety score gauge & live `log₁₀` recent-slot fee skyline chart.
- `js/i18n.js` — Instant English / Vietnamese (`EN / VI`) switch.
- `scripts/serve.mjs` — Hardened static server (blocks traversal, dotfiles, null bytes, `//` protocol-relative URLs, and case-insensitive internal paths).

## License
Released under the [MIT License](./LICENSE).
