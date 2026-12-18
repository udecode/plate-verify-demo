<!-- plate-verify-summary -->
## Plate Verify CI: Failed (3 findings)

Zero-PII local run on `src/editor.ts` (`platejs@54.0.0-beta.94`, seed `1337`).

**Coverage:** 3/6 suites executed (3 skipped: `records-security`, `browser-editor`, `browser-ime`) | Domain probes: 0 executed, 15 skipped.

| Suite | Status | Findings | Executed / Skipped Probes | Effective Ops | Duration |
| --- | --- | ---: | ---: | ---: | ---: |
| `editor` | passed | 0 | core | 132 | 1146ms |
| `sync-security` | failed | 2 | 0 / 5 | 11 | 199ms |
| `ai-sandbox` | failed | 1 | 0 / 10 | 15 | 65ms |

### Shrunk Counterexamples

- **SYNC-READ-CANARY-LEAK** (`sync-security`): Restricted canary bytes appeared in a wire frame sent to an access:read peer. — replay: `plate verify --replay .plate-verify/counterexamples/sync-security-sync-read-canary-leak-1.json`

  <details>
  <summary>Minimal counterexample (1 -> 1 step)</summary>

  ```json
  [
    {
      "access": "read",
      "action": "connect-read-projection",
      "actor": "bob-reader"
    }
  ]
  ```

  ```bash
  plate verify --replay .plate-verify/counterexamples/sync-security-sync-read-canary-leak-1.json
  plate verify src/editor.ts --suite sync-security --seed 1337 --emit-test tests/plate-verify
  ```
  </details>
- **SYNC-READ-CANARY-LEAK** (`sync-security`): Restricted canary bytes appeared in server.getDocument() for an access:read grant. — replay: `plate verify --replay .plate-verify/counterexamples/sync-security-sync-read-canary-leak-2.json`

  <details>
  <summary>Minimal counterexample (1 -> 1 step)</summary>

  ```json
  [
    {
      "access": "read",
      "action": "get-document-read-projection",
      "actor": "bob-reader"
    }
  ]
  ```

  ```bash
  plate verify --replay .plate-verify/counterexamples/sync-security-sync-read-canary-leak-2.json
  plate verify src/editor.ts --suite sync-security --seed 1337 --emit-test tests/plate-verify
  ```
  </details>
- **AI-SUGGEST-CONFINEMENT** (`ai-sandbox`): Agent confined to access:suggest landed a direct un-authored edit via delivery:"direct". — replay: `plate verify --replay .plate-verify/counterexamples/ai-sandbox-ai-suggest-confinement-3.json`

  <details>
  <summary>Minimal counterexample (1 -> 1 step)</summary>

  ```json
  [
    {
      "action": "suggest-confinement-escape",
      "targetId": "fill.0"
    }
  ]
  ```

  ```bash
  plate verify --replay .plate-verify/counterexamples/ai-sandbox-ai-suggest-confinement-3.json
  plate verify src/editor.ts --suite ai-sandbox --seed 1337 --emit-test tests/plate-verify
  ```
  </details>
