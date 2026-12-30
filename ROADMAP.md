# SBOM Portal roadmap (reminder)

Saved from the planning discussion. Nothing here is built yet unless marked done.

## Done
- Upload source zip / publish folder zip / Docker image tar, Syft SBOM (SPDX), Grype scan, report with "fix these first"
- Login, users, per-user isolation, CSRF, rate limiting
- Git integration: scan by GitLab repo URL, auto scan on push (webhook)

## More scanners
| Area | Tool | Why |
|---|---|---|
| Second opinion on libraries | Trivy, OSV-Scanner | One scanner can miss things |
| Hard-coded secrets | Gitleaks / TruffleHog | DB passwords and API keys in appsettings.json. Highest value add-on |
| Code security (SAST) | Semgrep (C#, Python, JS) | Code written with AI still needs review |
| Dockerfile / Compose issues | Hadolint, Trivy config, Checkov | Root user, latest tag, extra privileges |
| Image best practices (CIS-style) | Dockle | Docker CIS benchmark checks |
| Licenses | ScanCode / Syft licenses | Flag GPL/AGPL against company policy |
| Malware on uploads | ClamAV | Portal accepts files from outside |
| Running app tests | OWASP ZAP baseline | Later, against a running app |

## Portal features
- Pass/Fail verdict with a policy (for example no fixable High/Critical, no secrets)
- Split findings by owner: Developer (NuGet, pip) vs DevOps (base image, OS packages)
- Exceptions / waivers with reason, owner and expiry date
- Projects and versions, compare two scans (new / fixed / unchanged), trends dashboard
- Nightly re-scan of stored SBOMs with the fresh CVE database, alerts to email / Teams / Slack
- Post scan result back to GitLab (commit status / merge request comment), CI/CD API with token for pass/fail
- Exports: CSV, PDF, SARIF, CycloneDX; SBOM signing (cosign); Dependency-Track
- SSO (AD/LDAP/OIDC), roles (developer, security reviewer, admin), audit log
- PostgreSQL instead of SQLite, job queue (Redis), retention policy for old scans

## Suggested order
1. Phase 1: Gitleaks, Trivy or OSV-Scanner, Hadolint/Dockle, Pass/Fail verdict, history and compare
2. Phase 2: exceptions, nightly re-scan and alerts, GitLab status back, CI/CD API, SSO
3. Phase 3: Semgrep, ClamAV, license policy, ZAP
