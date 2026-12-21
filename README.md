# ReconKit

ReconKit is a bounded inventory tool for explicitly scoped web domains. Read this document for setup and the key operating limits, then use the CLI reference below.

ReconKit is a small Python command-line tool for authorized domain inventory. It makes bounded HTTP and HTTPS `GET` requests per explicitly scoped domain, then records selected response headers and inspects at most 128 KiB from each landing page for disclosed web server, application server, CMS, frontend framework, language/runtime, versioned asset fingerprints, same-host links, form metadata, script assets, source maps, API routes, and HTML comments. Its current signatures include PHP, Python, Node.js, Ruby, Java, .NET, WordPress, Drupal, Joomla, Angular, React, Vue.js, Next.js, jQuery, Bootstrap, and Lodash where recognizable response clues are present. Optional wordlist path discovery makes bounded, sequential requests for the scoped hostname. ReconKit does not request discovered page-map links, submit forms, follow path-discovery redirects, follow HTTPS redirects to other hosts, or exploit services.

Technology findings include the evidence, evidence source, and a low/medium/high confidence label. A version is reported only when the site discloses one; inferred languages have low confidence and no version unless the response exposes it. Fingerprinting is best-effort and cannot identify every technology behind a site, especially when headers and page markers are removed or hidden.

## Scope file

Copy `scope.example.json` and replace its contents with domains you are authorized to assess. The `authorized` field must be `true`, and targets must be exact domain names. Wildcards and IP addresses are rejected.

For each target, add the approval reference, owner, and expiry date under the optional `authorization` object. These fields are recorded in reports and the expiry is enforced when supplied. They improve auditability but do not verify permission; `authorized: true` remains an operator attestation.

```json
{
  "engagement": "Internal web review",
  "authorized": true,
  "targets": ["app.example.org", "portal.example.org"],
  "authorization": {
    "reference": "APPROVAL-1234",
    "owner": "Security team",
    "expires": "2027-01-31"
  }
}
```

## Run

Requires Python 3.10 or newer. Kali and other Debian-based systems protect system Python packages, so create and use a project virtual environment before installing dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If `python3 -m venv` is unavailable, install your distribution's `python3-venv` package first. After activation, run ReconKit with `python reconkit.py ...`; you can leave the environment later with `deactivate`.

For an editable packaged installation, install the runtime and build locks first, then run `python -m pip install --no-build-isolation --no-deps -e .`.

`requirements.txt` pins dnspython separately for Python 3.10 and Python 3.11 or newer. `pyproject.toml` contains package metadata and a `reconkit` console entry point. The implementation is split into `reconkit_core/config.py`, `models.py`, `network.py`, `fingerprint.py`, `discovery.py`, `ports.py`, and `reporters.py`.

Runtime and build dependencies are pinned with artifact hashes in `requirements.lock` and `requirements-build.lock`. Development tools are version-pinned in `requirements-dev.txt` for Ruff linting and dependency auditing. The project is proprietary and all rights are reserved; no public reuse license is granted.

To install the optional development tools in the active virtual environment and run the checks:

```bash
python -m pip install -r requirements-dev.txt
ruff check .
pip-audit -r requirements.txt
```

Run the offline unit suite with:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the suite and lint checks on Python 3.10, 3.12, and 3.14, then audits runtime dependencies. Reports include the tool version, current commit when available, resolved addresses, a SHA-256 hash of the exact scope file, and any supplied authorization metadata. On POSIX systems report files are atomically written with owner-only permissions. Output paths cannot overwrite source or scope files.

Standalone local code-review utilities are available in [the `vuln_finder` folder](../vuln_finder/README.md) on the Desktop. They scan source files for likely secrets and risky coding patterns without running the code or uploading it.

```bash
python3 reconkit.py --scope scope.json
```

The default output is the styled HTML report `reconkit-report.html`. Use a `.md` filename to create Markdown instead, and use `--json-output results.json` to also save machine-readable output. JSON keeps web data separate under `protocols.http` and `protocols.https`, including each protocol's status, headers, technologies, route findings, and errors.

The terminal view shows each domain's HTTPS status, DNS result, and detected technologies as the scan runs. Colors are enabled in interactive terminals; use `--no-color` for plain output.

## DNS address safety

ReconKit blocks a target when any address returned by the system resolver is not globally routable. This blocks private, loopback, link-local, multicast, reserved, and unspecified destinations by default. HTTP, HTTPS, path discovery, deep recon, TLS inspection, and TCP checks connect to the validated address captured at resolution time, so a later DNS answer cannot silently redirect those connections. Redirects remain limited to the exact scoped hostname, scheme, and port.

All HTTP requests across both protocols and enabled modules share a per-host cap. The default is 100 requests with 0.1 seconds between requests. Set `--max-requests-per-host` and `--request-delay` to change these limits. There are no automatic retries; rate limits and service-unavailable responses stop optional discovery. Ctrl+C stops the scan and writes a report for completed targets.

Internal-only targets require an explicit per-domain private address allowlist. Do not work around the block by substituting an IP literal; scope entries must remain domain names. The `authorized: true` field is an operator attestation and does not prove permission, so verify written authorization and the permitted hosts and ports before running ReconKit.

For an authorized internal assessment, add the exact private unicast addresses expected for each scoped domain. ReconKit blocks any private DNS answer not listed for that domain, as well as loopback, link-local, reserved, multicast, and unspecified addresses:

```json
{
  "engagement": "Approved internal web review",
  "authorized": true,
  "targets": ["portal.internal.example"],
  "private_ip_allowlist": {
    "portal.internal.example": ["10.20.30.40"]
  }
}
```

```bash
python3 reconkit.py --scope scope.json --output report.md --no-color
```

For a styled, self-contained HTML report, use an `.html` or `.htm` output filename:

```bash
python3 reconkit.py --scope scope.json --output reconkit-report.html --json-output results.json
```

The HTML report includes an overview dashboard and separate target cards for technologies, TLS, DNS, ports, security headers, and the page map. Markdown output also includes a target summary table.

## Optional TCP port checks

To enable port checks, add an explicit allowlist to the scope JSON and pass `--scan-ports`:

```json
"ports": [80, 443, 8080, 8443]
```

```bash
python3 reconkit.py --scope scope.json --output report.md --scan-ports
```

ReconKit attempts a TCP connection to each listed port on every validated address for a domain and records per-address results. It does not identify services, log in, send protocol commands, probe UDP, or exploit services. The timeout is 0.5 seconds per address and port, and a scope file can list at most 32 ports.

For open ports, the report shows a likely service based on the port number; this is a hint, not service verification. TLS inspection reports certificate metadata when verification succeeds. For an invalid certificate, it records the negotiated TLS version, cipher, SHA-256 certificate fingerprint, and verification error using a second read-only handshake. Security-header checks are advisory and include basic CSP, HSTS, cookie, CORS, and cache policy checks. Cookie values are never saved; only their attribute presence is summarized. DNS output includes A, AAAA, MX, NS, TXT, and CAA records when available.

The page map extracts same-host links, form actions, methods, and field names from the landing page already fetched. ReconKit does not request the discovered links or submit forms, and it never records form values. It lists at most 100 links and 50 forms per target.

Client-side CTF hints are extracted from the fetched HTML. They include same-host script paths, source-map references, literal API routes used by common fetch/Axios calls, and up to 12 HTML comments. The default mode does not fetch JavaScript bundles or source maps.

For deeper CTF recon, opt in with `--deep-recon`. It checks `robots.txt` and `sitemap.xml`, reads same-origin script assets, extracts likely API routes and library version banners, and reads source-map `sources` filenames without saving embedded source content. Requests stay on the selected scheme, hostname, and port; redirects are not followed. Deep recon is sequential and capped at 30 requests per protocol, 20 JavaScript assets, five source maps, and 256 KiB read per response. It stops on HTTP 429 or 503.

```bash
python3 reconkit.py --scope scope.json --deep-recon --discover-paths --output reconkit-report.html
```

Generate both report formats with:

```bash
python3 reconkit.py --scope scope.json --output report.md --json-output results.json --scan-ports
```

## Optional path discovery

For CTFs or other explicitly authorized targets, enable a small built-in path list:

```bash
python3 reconkit.py --scope scope.json --discover-paths --output reconkit-report.html
```

Or provide your own newline-delimited relative paths. Blank lines and `#` comments are ignored; full URLs, query strings, fragments, backslashes, and `..` path segments are skipped. Wordlists are capped at 1,000 entries. A word without an extension is checked with and without a trailing slash; use `--extensions php,html,txt,bak` to add file variants. The total is capped at 1,999 candidates plus one random soft-404 baseline request per protocol. Requests are sequential, spaced by 0.1 seconds, read at most 512 response bytes, and stop if the host returns HTTP 429 or 503. Redirects are recorded but not followed. Matching the random baseline response filters many catch-all 404 pages, though dynamic error pages can still produce false positives.

Add common CTF file extensions and a custom wordlist with:

```bash
python3 reconkit.py --scope scope.json --discover-paths --wordlist paths.txt --extensions php,html,txt,bak,zip --output reconkit-report.html
```

Use this only with written authorization and a scope that permits DNS, HTTP, and HTTPS requests. When `--scan-ports` is enabled, confirm the listed ports and every resolved address are also in scope. Path discovery is opt-in and only tests relative paths against scoped hostnames. Each domain starts with one landing-page `GET` request over each protocol, with a five-second timeout and a 128 KiB response-body inspection limit. Landing-page redirects are followed only when they remain on the exact approved hostname, protocol, and port. HTTP redirects are reported with their `Location` header; they are not treated as connection failures.

For CTF services on alternate web ports, set `--http-port` or `--https-port`. Any non-default port must also be listed in the scope file's `ports` list. For example, if the scope lists 8080 and 8443:

```bash
python3 reconkit.py --scope scope.json --http-port 8080 --https-port 8443 --discover-paths --scan-ports
```

The tool reports HTTP redirects and their `Location` header as normal results. It does not follow a redirect that changes host, scheme, or port.
