# ReconKit

ReconKit is a small Python command-line tool for authorized domain inventory. It makes one HTTP and one HTTPS `GET` request per explicitly scoped domain, then records selected response headers and inspects at most 128 KiB from each landing page for disclosed web server, application server, CMS, frontend framework, language/runtime, versioned asset fingerprints, same-host links, form metadata, script assets, source maps, API routes, and HTML comments. Its current signatures include PHP, Python, Node.js, Ruby, Java, .NET, WordPress, Drupal, Joomla, Angular, React, Vue.js, Next.js, jQuery, Bootstrap, and Lodash where recognizable response clues are present. Optional wordlist path discovery makes bounded, sequential requests on both protocols for the scoped hostname. ReconKit does not request discovered page-map links, submit forms, follow path-discovery redirects, follow HTTPS redirects to other hosts, or exploit services.

Technology findings include the evidence ReconKit used. A version is reported only when the site discloses one; inferred languages are labeled as inferred and have no version unless the response exposes it. For example, Joomla, Drupal, and WordPress signatures imply PHP, while frontend framework signatures imply JavaScript on the client side. Fingerprinting is best-effort and cannot identify every technology behind a site, especially when headers and page markers are removed or hidden.

## Scope file

Copy `scope.example.json` and replace its contents with domains you are authorized to assess. The `authorized` field must be `true`, and targets must be exact domain names. Wildcards and IP addresses are rejected.

```json
{
  "engagement": "Internal web review",
  "authorized": true,
  "targets": ["app.example.org", "portal.example.org"]
}
```

## Run

Requires Python 3.10 or newer. Install the DNS-record lookup dependency with:

```bash
python3 -m pip install -r requirements.txt
```

```bash
python3 reconkit.py --scope scope.json
```

The default output is the styled HTML report `reconkit-report.html`. Use a `.md` filename to create Markdown instead, and use `--json-output results.json` to also save machine-readable output. JSON keeps web data separate under `protocols.http` and `protocols.https`, including each protocol's status, headers, technologies, route findings, and errors.

The terminal view shows each domain's HTTPS status, DNS result, and detected technologies as the scan runs. Colors are enabled in interactive terminals; use `--no-color` for plain output.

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

ReconKit attempts a TCP connection to each listed port on one resolved address per domain and records ports that accept a connection. It does not identify services, log in, send protocol commands, probe UDP, or exploit services. The timeout is 0.5 seconds per port, and a scope file can list at most 32 ports.

For open ports, the report shows a likely service based on the port number; this is a hint, not service verification. TLS inspection on port 443 reports the certificate, negotiated TLS version, cipher, and expiry. The security-header review is advisory and checks for common missing response headers. DNS output includes A, AAAA, MX, NS, TXT, and CAA records when available.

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

Use this only with written authorization and a scope that permits DNS, HTTP, and HTTPS requests. When `--scan-ports` is enabled, confirm the listed ports and resolved address are also in scope. Path discovery is opt-in and only tests relative paths against scoped hostnames. Each domain gets one landing-page `GET` request over each protocol, with a five-second timeout and a 128 KiB response-body inspection limit. Landing-page redirects are followed only when they remain on the exact approved hostname, protocol, and port. HTTP redirects are reported with their `Location` header; they are not treated as connection failures.

For CTF services on alternate web ports, set `--http-port` or `--https-port`. Any non-default port must also be listed in the scope file's `ports` list. For example, if the scope lists 8080 and 8443:

```bash
python3 reconkit.py --scope scope.json --http-port 8080 --https-port 8443 --discover-paths --scan-ports
```

The tool reports HTTP redirects and their `Location` header as normal results. It does not follow a redirect that changes host, scheme, or port.
