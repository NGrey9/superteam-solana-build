# Superteam Vietnam — Build Station: Winter Challenge Submission Dossier

- **Product:** **SolScope** — Live Solana Token-2022 Extension Auditor, Binary Wire Transaction Pre-Flight Firewall & Priority Fee Telemetry
- **Target Programs (Verified `$0.00` Upfront Cost, Vietnam-Native):**
  1. **Primary (`$10,000 USDC`):** Superteam Vietnam — **Build Station: Winter Challenge** (`Transfer Builder` Seat · Finale / Demo Day **January 16, 2027**)
  2. **Companion (`1,000 USDC`, 15 winners × `50–100 USDC`):** **Build Station: Winter Challenge | Race Updates** (`https://earn.superteam.fun/listing/build-station-winter-challenge-race-updates` · Deadline **January 19, 2027 23:59 GMT+7**)
- **Repository:** `https://github.com/NGrey9/superteam-solana-build`
- **Builder:** Thanh Nhan Nguyen (`NGrey9`, NhanNT Studio, Vietnam, GMT+7)

---

## 1. Zero-Trap Superteam Earn Triage Log (Verified Live Dec 26, 2026)
- **`MultiHopper Build & Route Challenge` (`5,000 USDC`) — SKIPPED (Volume Trap):** Official listing terms explicitly require **`$100,000+` real Solana mainnet production volume** (`"If your product does not generate at least $100,000 of transaction volume, you will not qualify. ONLY PRODUCTION VOLUME IS COUNTED. Devnet volume does not."`).
- **`Superteam Ukraine — AI in Action` (`750 USDG`) — SKIPPED:** Regional Ukraine content listing (`REGION: Ukraine`).
- **`Build Station: Winter Challenge` (`$10,000 USDC` + `1,000 USDC` Race Updates) — SELECTED:** 100% Vietnam-native, `$0.00` upfront cost, open to `Transfer Builder` Solana builds, and Race Updates is judged on **visible engineering progress & builder learnings** (`views, likes, and follower count do not affect scoring`).

---

## 2. Project Summary (Winter Challenge Registration & Pitch)

**SolScope** is a zero-dependency, browser-native Solana security workbench that protects Solana users, DAO treasurers, and Blink/dApp signers before they approve a token or transaction — querying **live Solana Mainnet-Beta and Devnet JSON-RPC (`$0`, no API key, zero wallet private keys requested)**:

1. **Live Token-2022 Extension Firewall (`SOL-01..SOL-09`):** Inspects real on-chain `jsonParsed` mint accounts in a single `getAccountInfo` JSON-RPC call (e.g., live Mainnet & Devnet **PYUSD Token-2022** with all 8 live extensions including `permanentDelegate`, `transferFeeConfig`, `transferHook`, `mintCloseAuthority`, and `confidentialTransferMint`, plus **USDC**, **BONK**, **JUP**) and exports deterministic Markdown audit reports.
2. **Binary Wire Transaction & Blink Pre-Flight Decoder:** Decodes raw Base64 **Legacy and Versioned (`v0`)** Solana wire transactions directly in the browser — catching **`Token.SetAuthority` account takeovers**, **`System.Assign` wallet hijacks**, **`SPL Approve` delegate drains**, **`CloseAccount` rent sweeps**, and **Priority Fee spikes**, with optional 1-click live `simulateTransaction` RPC preflight.
3. **Live Priority Fee Percentiles & Rent-Exemption Telemetry:** Fetches live `getRecentPrioritizationFees` (`150` recent slots across contended Mainnet `WSOL + USDC` write-locked accounts or Devnet global slots) and `getMinimumBalanceForRentExemption` (`165B` Token Account & `82B` Mint Account) in a single JSON-RPC 2.0 batch POST, rendering a `log₁₀` live slot fee skyline with an interactive Compute Unit fee calculator and instant **EN / VI** Vietnamese/English switch.

---

## 3. Ready-to-Record 2-Minute Video Script for `Race Updates` (`1,000 USDC`, 15 Winners)

*(Post on X / LinkedIn / Facebook tagging `@SuperteamVN` `@solana` with `#WinterChallenge #RaceUpdates`, then submit the link on Superteam Earn before Jan 19 2027 23:59 GMT+7!)*

- **0:00–0:25 — What Inspired SolScope (EN / VI):**
  - *EN:* "Joining Superteam Vietnam's Build Station Winter Challenge as a Transfer Builder, I noticed two huge blind spots on Solana: Token-2022 extensions like Permanent Delegate that let an issuer burn or transfer tokens, and raw Base64 Blink transactions users blind-sign. So I built **SolScope** — a $0, zero-dependency browser firewall that talks live to Solana RPC."
  - *VI:* "Tham gia Build Station Winter Challenge của Superteam Vietnam ở nhóm Transfer Builder, mình nhận ra hai rủi ro lớn trên Solana: các extension của Token-2022 như Permanent Delegate và việc ký mù giao dịch Blink Base64. Mình xây dựng **SolScope** — tường lửa chạy trực tiếp trên trình duyệt kết nối live Solana RPC với chi phí $0."
- **0:25–0:55 — Live Demo: Token-2022 Audit on Mainnet & Devnet:**
  - Click **PYUSD (Token-2022)** live on Mainnet-Beta -> show real live Slot #, real RPC latency, and all 8 real on-chain Token-2022 extensions (`permanentDelegate`, `transferFeeConfig`, `transferHook`, etc.) parsed live from Solana RPC. Switch to **USDC** & **BONK** to contrast classic SPL tokens, then toggle **EN / VI**.
- **0:55–1:30 — Where I Got Stuck & What Builders Can Learn:**
  - *Real Engineering Lesson:* "Two real traps I hit and solved: First, Solana's default `api.mainnet-beta.solana.com` blocks localhost browser CORS with `403` — probing live CORS headers led me to pair `solana-rpc.publicnode.com` (`Access-Control-Allow-Origin: *`) for Mainnet-Beta with `api.devnet.solana.com` for Devnet. Second, writing a zero-dependency binary Solana wire decoder forced exact compact-u16 and `0x80` v0 versioned-message parsing so we can decode `SetAuthority` + `System.Assign` drainer instructions before anyone clicks Sign."
- **1:30–1:55 — Live Tx Drainer Catch + Priority Fees & Next Steps:**
  - Open **Tx & Blink Firewall** -> click **Malicious SetAuthority + Assign Drainer** (`BLOCK · CRITICAL`) vs **Safe Payment Blink** (`ALLOW · SAFE`), then flash **Priority Fees & Rent** live slot chart! "Next milestone before Jan 16 Demo Day: Phantom/Solflare wallet-adapter hook + Solana Actions/Blinks URL inspector."
