# ReconKit readiness review

**Review date:** 2026-12-21  
**Reviewed version:** 0.3.0  
**License status:** Proprietary; all rights reserved

## Assessment

ReconKit is suitable for a controlled internal pilot against written, explicitly scoped authorization. It is not yet validated for a broad public release or an unmonitored production security program. The implementation now has bounded requests, hostname and address scope checks, pinned connections, report provenance, private report files, dependency pins, CI configuration, and an offline unit suite. These controls reduce risk, but they do not replace independent review or operational validation.

**Readiness rating: 6/10 for controlled pilot; 3/10 for public production use.** The lower public rating reflects incomplete validation evidence and limited operating history, rather than a claim that every feature is unsafe.

## Changes completed

- Split discovery, network, fingerprinting, models, port checks, and reporting into `reconkit_core` modules.
- Fixed the missing `json` import in deep source-map handling and added a malformed-source-map regression case.
- Require an explicit authorized scope, reject unsafe or malformed entries, support authorization metadata and expiry, and block non-public DNS answers unless an exact private unicast address is allowlisted.
- Pin HTTP, HTTPS, and TCP checks to the validated DNS answers; disable environment proxies; restrict followed redirects to the exact scoped host, scheme, and port.
- Share a per-host HTTP request budget across protocols and optional discovery. Path discovery and deep recon remain opt-in and bounded.
- Add response-header and TLS observations, technology evidence labels, and per-address port results.
- Add atomic owner-only report writes on POSIX, output-path protections, scope hashes, tool version, commit ID, and cancellation status in reports.
- Add package metadata, a proprietary all-rights-reserved notice, pinned runtime/build dependencies, and a CI workflow.

## Verification performed

- `python -m unittest discover -s tests -v`: 14 tests discovered; 13 passed and 1 local HTTP fixture test skipped because this sandbox cannot bind loopback ports.
- `python -m compileall -q reconkit.py reconkit_core tests`: passed.
- `git diff --check`: passed.
- `python reconkit.py --help`: passed.
- Offline, hash-checked runtime dependency resolution: passed for the active Python 3.14 environment.

Ruff, `pip-audit`, editable package installation, and the live HTTP integration test could not be confirmed in this environment. The configured CI workflow should provide those checks on Python 3.10, 3.12, and 3.14. A live scan was not used as a readiness test because this environment cannot resolve the previously scoped host.

## Remaining release gates

1. Run the CI workflow successfully on all configured Python versions, including Ruff and `pip-audit`.
2. Verify editable/wheel installation in a clean environment and confirm the console entry point works.
3. Run the HTTP integration test in an environment that permits loopback binding.
4. Perform a low-volume staging scan with written authorization and review report accuracy, cancellation, DNS pinning, redirect handling, request counts, and failure behavior.
5. Review the scope and report handling process for the deployment environment, including retention and access to potentially sensitive inventory data.
6. Add an independent code/security review before broad distribution or use for high-impact assessments.

## Distribution and rights

The repository carries a proprietary notice and grants no rights to use, copy, modify, publish, distribute, sublicense, or sell the software without prior written permission from its copyright owner(s). Public source visibility, if chosen, does not grant a reuse license. Confirm the copyright owner names and year before distributing any copy.

## Intended operating limits

ReconKit is a bounded inventory and reconnaissance aid, not a vulnerability scanner or proof of security. Fingerprints and port-service labels can be incomplete or incorrect. Header findings are advisory. `authorized: true` is an operator attestation and does not establish permission. Use exact written scope and respect engagement request-rate and port limits.
