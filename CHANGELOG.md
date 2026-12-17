# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Reports include the evidence linked to each finding. Screenshots and HTTP requests/responses appear under the finding in the HTML, PDF and Word (Technical, Developer) reports. Screenshots are re-encoded so metadata such as EXIF is not carried over, large images are scaled down and WEBP/GIF become PNG. HTTP evidence always uses the masked text. Rejected evidence and the executive templates are left out, and a report builder option turns evidence off. The evidence page already said linked evidence goes into the report; now it does.
- Discovery reports technology versions (for example `nginx 1.18.0`, `PHP 8.1.2-1ubuntu2.14`, `WordPress 6.4.2`, `jQuery 3.6.0`) from response headers, the meta generator tag, cookies and specific page markers. Plain words in page text no longer count as a technology.
- Discovery lists each subdomain with its scope status and the technologies it runs. Only subdomains that are in the project scope are contacted (one request each, at most 10, four at a time); out-of-scope subdomains and runs without a project are listed but not contacted. The Attack Surface shows which subdomain each technology was seen on.
- Known-vulnerability lookup in the Discovery panel. Software versions found during discovery can be looked up in the NIST NVD with one button; only the product name and version are sent, results are cached for 7 days, and CISA KEV entries are marked. An optional `NVD_API_KEY` raises NVD's rate limit.
- "Draft finding" next to each discovered version creates a version-disclosure finding, or a component-with-known-vulnerabilities finding after a lookup, with WSTG ID, CWE, reproduction steps and NVD references.
- Live demo on GitHub Pages. It serves only the frontend, so it runs in checklist-only mode with progress saved in the browser, shows a banner that explains this, does not look for a backend, and follows the browser language when none is chosen.

### Security

- Discovery follows redirects itself and runs the private-address (SSRF) check on every hop, so a public target can no longer redirect a request to an internal address.

## [1.0.0] - 2026-11-11

First tagged release. It covers the work from August to November 2026.

### Testing workflow

- WSTG v4.2 checklist with a list and detail layout, test steps, example commands, tools and a three-state result (no issue, issue found, not applicable), in English and Turkish.
- OWASP Top 10:2025 and OWASP Top 10 for LLM Applications 2025 checklists.
- Project-based flow with five steps, a "next step" card, page help and empty states.
- Scope definition, Attack Surface Discovery and a read-only attack surface workspace.
- Authorization matrix of roles and endpoints, which creates an ATHZ finding when the results don't match.
- Notebook, WSTG to OWASP Top 10 and CWE mapping, and study metrics.
- Kanban board.

### Findings and evidence

- CVSS v3.1 calculator and severity-sorted findings with filters.
- Finding templates, a proof-of-concept field and duplicate detection.
- Evidence uploads with paste and drag and drop, and content validation.
- Import from Nmap, Nikto, WPScan, Burp Suite and ZAP.
- Rule-based attack-chain correlation.
- Retest workflow and retest report.

### Reports

- DOCX, HTML and PDF reports with an executive summary, risk summary, findings and an authorization testing section.
- Report percentages and dates follow the report language, and coverage is counted against the full checklist.

### AI assistance (optional)

- Anthropic, OpenAI, Google Gemini and Ollama, with keys entered in the interface (bring your own key) and stored encrypted.
- Drafts for descriptions, remediation and summaries, CWE, severity and CVSS suggestions, next-test suggestions and screenshot analysis. Every AI output is a draft for the user to review.
- Secret and personal data redaction before data is sent to a provider.

### Security

- Local-only defaults: the API binds to `127.0.0.1`, debug is off, CORS is narrow, Origin and Host are checked, and a random secret key is generated.
- Single-user password sign-in with a `SameSite=Strict` session cookie, login throttling and a loopback-only first-password screen.
- Internal error details are hidden from responses and shown only in the backend log under an error ID.

### Setup and project

- Docker image and Docker Compose setup, published on `127.0.0.1` only.
- Project backup to a single JSON file and restore as a new project.
- Tests for the backend and frontend, run in CI on every pull request.
- Licensing clarified: code under MIT, `data/` under CC BY-SA 4.0, and the project is independent from OWASP.
- README in English and Turkish, with a demo GIF and screenshots; contributing guide, security policy and issue templates.

[Unreleased]: https://github.com/enesbaldemir/WSTG-Copilot/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/enesbaldemir/WSTG-Copilot/releases/tag/v1.0.0
