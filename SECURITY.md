# Security Policy / سياسة الأمان

**SkillTrust** is a security registry and static analysis gate for AI agent ecosystems. We take scanner bypasses, XSS/CSP issues, supply-chain vulnerabilities, and false-positive appeals seriously.

---

## Supported Versions

| Version | Status | Support |
|---|---|---|
| `v3.2.x` (Current) | ✅ Supported | Active security patches & scanner hardening |
| `< v3.2.0` | ❌ Unsupported | Please upgrade to the latest `v3.2.x` release |

---

## Reporting a Vulnerability (Responsible Disclosure)

If you discover a scanner bypass, XSS/injection vulnerability, GitHub Action issue, or CLI/MCP security flaw:

1. **Report privately** via **[GitHub Security Advisories](https://github.com/sjadalarshd-gif/skilltrust/security/advisories/new)** on `sjadalarshd-gif/skilltrust`.
2. **Include:**
   - Clear description and minimal reproduction payload/steps.
   - Affected SkillTrust version (`@skilltrust/scanner`, `@skilltrust/cli`, `@skilltrust/mcp`, `action.yml`, or web portal).
   - File paths / line numbers and estimated impact (CVSS if known).
3. **Response targets:**
   - Acknowledgement within **72 hours**.
   - Regular status updates until patched and released with credit (if requested).

Please allow time for a fix and coordinated release before public disclosure.

---

## False-Positive Appeals & Maintainer Verification

SkillTrust grades artifacts using deterministic static rules, AST/taint analysis, and capability profiling. If a legitimate skill or MCP server was mistakenly quarantined or downgraded:

1. Open a public GitHub Issue titled:
   `[False-Positive] <artifact-id> — <short reason>`
2. Include:
   - The `artifactId` (and `STSA-2026-XXXX` ID if listed in `api/v1/advisories/index.json`).
   - The triggering rule ID(s) (e.g., `PI-001`, `CMD-002`, `DF-001`, `MCP-004`).
   - Context explaining why the flagged lines are benign (e.g., documentation examples, test fixtures, intentional local build cleanup).
3. **Review SLA:**
   - Standard rule tuning appeals: within **5 business days**.
   - Complex AST/dataflow appeals: within **10 business days**.
   - Once resolved, the next automated registry sync updates the score, clears quarantine, and records the recovery in `drift-radar.json`.
