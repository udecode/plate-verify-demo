# Plate Verify Demo

A 3-minute, zero-key technical proof repository for **Plate Business** (`$4,990/yr`) and **`plate verify` CI**.

## Inspect in 3 minutes

1. **See a real red PR caught before merge ([PR #1](https://github.com/udecode/plate-verify-demo/pull/1)):** A 4-line refactor accidentally weakens wire-level read projection and agent locked-block confinement in `src/security-policy.ts`. `plate verify` fails CI, uploads a SARIF 2.1.0 alert to GitHub Code Scanning, shrinks the failing trace to a minimal counterexample, prints exact executed vs skipped suite and probe counts, and emits a standalone regression test (`--emit-test`).
2. **See the minimal fix turn CI green ([PR #2](https://github.com/udecode/plate-verify-demo/pull/2)):** Restoring the 4 lines turns every boundary probe green.
3. **Verify cryptographic proof artifacts locally with zero API key:**

```bash
node scripts/verify-proof-artifacts.mjs
```

Using standard Node 22 WebCrypto and `node:zlib` (zero network calls, zero API key), `verify-proof-artifacts.mjs` verifies:

- **`proof-artifacts/audit-evidence.pae1.json`:** Real Ed25519-signed `pr1.audit-evidence.` WORM audit bundle exported from `@plate-business/security-kernel` over a live `SyncServer` hash chain, including a negative 1-byte tamper rejection test.
- **`proof-artifacts/compliance-pdf/`:** Real before (`unredacted-source.pdf`) and after (`redacted-compliance.pdf`) PDFs proving `CANARY-CONFIDENTIAL-DEAL-4990` is present in the source `/FlateDecode` stream, `0` bytes survive decompression in the redacted Compliance PDF, `/Info` metadata is scrubbed, and the Ed25519 attestation rejects 1-byte tampering.
- **`proof-artifacts/release-pin.json`:** The pinned `plate-release-v1` Ed25519 public key used by `@platejs/cli` and `udecode/plate-verify-action@v1` to verify signed `plate-verify` release bundles offline.

## Architecture & zero-hosting guarantee

- **Zero Plate hosting:** Your editor, sync server, database, and documents run 100% on your infrastructure.
- **Zero customer PII in CI:** `plate verify` runs inside your own GitHub Actions runner or local shell. Online runs exchange only `PLATE_VERIFY_KEY` at `POST https://api.platejs.org/verify/license` for a locally cached Ed25519 JWT (up to 72 hours of transient API outage grace), or run air-gapped with `--offline --license-jwt`.
- **Honest scope:** This public MIT demo repository does not contain private `@plate-business/*` commercial source code. Commercial packs (`security-kernel`, `agent-security`, `compliance-pdf`, `records-security`) install into your private repository via authenticated `shadcn` registry auth (`https://api.platejs.org/r/business/{name}.json`).

## Links

- [Security & Zero-Hosting Boundary](https://platejs.org/security)
- [Plate Verify CI Docs](https://platejs.org/docs/business/verify)
- [Pricing & Prepaid Annual Invoice / PO ($4,990/yr)](https://platejs.org/pricing#business-invoice)
