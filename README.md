<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="Open Quantum Secure: cryptographic inventory and post-quantum migration planning" src="docs/assets/hero-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/jimbo111/open-quantum-secure/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/jimbo111/open-quantum-secure/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="docs/assets/badges/license-mit.svg"></a>
  <a href="go.mod"><img alt="Go 1.25+" src="docs/assets/badges/go-1.25.svg"></a>
  <a href="https://cyclonedx.org/capabilities/cbom/"><img alt="CBOM: CycloneDX 1.7" src="docs/assets/badges/cbom-cyclonedx-1.7.svg"></a>
  <a href="https://csrc.nist.gov/projects/post-quantum-cryptography"><img alt="PQC: FIPS 203, 204, 205" src="docs/assets/badges/pqc-fips-203-204-205.svg"></a>
  <a href="https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html"><img alt="SARIF 2.1.0" src="docs/assets/badges/sarif-2.1.0.svg"></a>
</p>

<p align="center">
  <a href="#whats-new-december-2026"><b>What's new</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#reference"><b>Reference</b></a> ·
  <a href="#pqc-migration-timeline-as-of-2026-12"><b>PQC timeline</b></a> ·
  <a href="https://github.com/jimbo111/open-quantum-secure/releases"><b>Releases</b></a>
</p>

---

**OQS Scanner** builds a cryptographic inventory of your software and
infrastructure and tells you what a quantum computer will break. It reads
config files, checked-in keys and certificates, and source code (through
ast-grep and other source engines), plus binaries and live TLS/SSH endpoints or
Zeek/Suricata logs when you point it at them. Every finding is classified for
quantum risk and mapped to a NIST-standardized replacement (ML-KEM, ML-DSA,
SLH-DSA), with a migration snippet where one applies. The results come out as
a 0–100 Quantum Readiness Score, a CycloneDX 1.7 CBOM, SARIF for code
scanning, and checks against eleven national and industry compliance
frameworks. It is a single Go binary with no backend. Only the probes you
enable, and the optional CT lookup, touch the network.

<p align="center">
  <img alt="Terminal output of oqs-scanner scan --path . on the demo fixture: a verdict line, a Fix first list, the findings table and the readiness and agility scores" src="docs/assets/demo-terminal.svg" width="100%">
</p>

<sub>A real capture (<a href="docs/assets/demo-scan.ansi"><code>docs/assets/demo-scan.ansi</code></a>) of a run on the checked-in fixture <a href="docs/assets/testdata/demo-app"><code>docs/assets/testdata/demo-app</code></a>, an <code>nginx.conf</code> and a Python file. Regenerate it with <code>python3 docs/assets/generate.py --capture &lt;binary&gt;</code>.</sub>

## What's new (December 2026)

<table>
<tr><td width="50%" valign="top">

**Crypto-agility report.** The QRS says how much quantum-vulnerable crypto
you have; the [agility score](#what-you-get) says how hard it is to swap.
Each finding records where its algorithm comes from: hard-coded in a call,
a library default, or a negotiable config value. Gate on it with
`--min-agility N`.

</td><td width="50%" valign="top">

**Stable baselines.** SARIF fingerprints (v2) are built from the algorithm
family, the repo-relative path and the normalized line text. They survive line
shifts, checkout paths and a changed engine set, so `--baseline` reports only
findings that are actually new.

</td></tr>
<tr><td valign="top">

**Fits into CI.** JUnit, GitLab SAST and Code Quality, and GitHub
annotations. `--output-format fmt=path` writes several reports from one scan.
`oqs-scanner diff` and the Action's `mode: diff` scan only changed files. A
GitLab CI template and pre-commit hooks ship in the repo.

</td><td valign="top">

**Less noise.** Test, fixture and generated code is reported but not
scored or gated (`--include-tests` to count it). Vendored directories are
skipped (`--include-vendored`). `usedforsecurity=False` hashes are marked
non-security. The table gains a severity column, `--min-severity`, `--all` and
`--explain`.

</td></tr>
<tr><td valign="top">

**New US guidance.** Two compliance frameworks: `us-eo-14412` (federal
high-value systems: PQ key establishment by 2030-12-31, PQ signatures by
2031-12-31, TLS 1.3 by 2030-01-02) and `nsa-pqc-immediate-actions`. The
[2026-12-02 ONCD/NSA/CISA joint statement](#pqc-migration-timeline-as-of-2026-12)
adds no deadlines; it urges agencies to speed up the EO 14412 migration.

</td><td valign="top">

**Better source coverage.** New ast-grep rules for Go (DES, 3DES, RC4, DSA,
x509, ECDH), Python (pycryptodome, `cryptography` hazmat, PyJWT) and Node
(`createCipheriv`, node-forge), with key-size resolution. Adapters for
cipherscope, cryptoscan, cryptodeps and cbomkit-theia are tested in CI
against their upstream releases.

</td></tr>
<tr><td valign="top">

**React to a new advisory in minutes.** [Policy rules](#policy-file) turn
"no RSA below 3072 bits" or "no P-256 in the payment service" into a gate
without a scanner release. `oqs-scanner check` applies a policy or a
framework to a saved JSON report without rescanning, and
`oqs-scanner inventory diff` lists what was added and resolved between two
reports.

</td><td valign="top">

**Fix first, then the rest.** The table and HTML report open with the five
locations whose fix clears the most risk. CNSA 2.0, NIST IR 8547 and
EO 14412 deadlines that have not passed yet are warnings. Broken algorithms
still fail now. Release binaries are signed with cosign (keyless) and carry
SLSA build provenance.

</td></tr>
</table>

## Quick start

```bash
# 1. Install: latest release binary (needs bash), go install (current main), or from source
curl -sSL https://raw.githubusercontent.com/jimbo111/open-quantum-secure/main/install.sh | bash
go install github.com/jimbo111/open-quantum-secure/cmd/oqs-scanner@latest
git clone https://github.com/jimbo111/open-quantum-secure.git && cd open-quantum-secure && go build -o oqs-scanner ./cmd/oqs-scanner

# 2. Scan a repository (the current directory unless you name one)
oqs-scanner scan --path .

# 3. See which engines are available and what coverage you are missing
oqs-scanner engines doctor
```

`install.sh` checks the binary against the release's `checksums.txt` and
installs nothing on a mismatch. With [cosign](https://docs.sigstore.dev/)
v2.4 or later on `PATH` it also verifies the keyless signature on
`checksums.txt`, and `OQS_REQUIRE_SIGNATURE=1` makes that check mandatory.
`OQS_VERSION=v2.2.1` installs a given release and `OQS_INSTALL_DIR` changes
where it goes. Release binaries also carry SLSA build provenance:
`gh attestation verify oqs-scanner-linux-amd64 --repo jimbo111/open-quantum-secure`.

> [!IMPORTANT]
> Out of the box, `scan --path .` runs only the embedded file engines:
> **config-scanner** for config files and **keyfile** for keys and
> certificates. To find crypto API calls in **source code**, install
> [ast-grep](https://ast-grep.github.io/) (`cargo install ast-grep` or
> `npm i -g @ast-grep/cli`). The scanner picks it up from `PATH`, along with
> cipherscope and cryptoscan if you have them. The container image ships
> ast-grep, so it covers source code with no other setup:
> `docker run --rm -v "$PWD:/src:ro" --entrypoint oqs-scanner ghcr.io/jimbo111/open-quantum-secure:latest scan --path /src`
> [semgrep](https://semgrep.dev/) is opt-in: it runs only when you name it
> with `--engine`. Without any source engine the scan says so, and
> `--require-source-engine` turns that into exit code 2.
> **Binary** scanning needs `--scan-type binary` or `--scan-type all`. The
> **network** engines run only when you give them targets or logs
> (`--tls-targets`, `--ssh-targets`, `--ct-lookup-targets`, `--zeek-ssl-log`,
> `--suricata-eve`).

A few common runs:

```bash
oqs-scanner scan --path . --format html --output report.html          # shareable report
oqs-scanner scan --path . --format cbom --output cbom.json             # CycloneDX 1.7 CBOM
oqs-scanner scan --path . --compliance cnsa-2.0,ncsc-uk                # policy check, exit 1 on violations
oqs-scanner scan --path . --baseline main.json --fail-on high          # fail only on findings not in an earlier report
oqs-scanner diff --staged --fail-on high                               # only the files you are about to commit
oqs-scanner scan --path . --compliance us-eo-14412 --explain           # federal PQC deadlines, with the fix under each finding
oqs-scanner scan --path . --tls-targets api.example.com:443 --deep-probe   # does the server offer ML-KEM?
oqs-scanner scan --path . --scan-type all --binary-path ./dist/app     # source files + binary artifacts
```

## How it works

```mermaid
flowchart LR
    CLI["oqs-scanner CLI<br/>scan · diff · check · compliance-report"] --> ORCH["Orchestrator<br/>engine selection · timeouts · cache"]

    subgraph FILE["File engines (--path)"]
        direction TB
        CFG["config-scanner<br/>(embedded)"]
        KEY["keyfile<br/>(embedded)"]
        SRC["ast-grep · semgrep<br/>cipherscope · cryptoscan<br/>(external, from PATH)"]
        DEP["cryptodeps · syft · cdxgen<br/>cbomkit-theia (external)"]
        BIN["binary-scanner<br/>(embedded, --scan-type binary|all)"]
    end

    subgraph NET["Network engines (explicit targets)"]
        direction TB
        TLS["tls-probe<br/>--tls-targets"]
        SSH["ssh-probe<br/>--ssh-targets"]
        CT["ct-lookup<br/>--ct-lookup-targets"]
        ZEEK["zeek-log<br/>--zeek-ssl-log"]
        SURI["suricata-log<br/>--suricata-eve"]
    end

    ORCH --> FILE
    ORCH --> NET
    FILE --> NORM
    NET --> NORM

    NORM["Normalize · dedupe · corroborate<br/>quantum-risk classification<br/>impact graph · HNDL · QRS"] --> OUT
    NORM --> COMP

    subgraph OUT["Outputs (--format)"]
        direction TB
        O1["table · json · csv"]
        O2["sarif · html · junit"]
        O3["cbom (CycloneDX 1.7)"]
        O4["github · gitlab-sast<br/>gitlab-codequality"]
    end

    COMP["Compliance (--compliance)<br/>cnsa-2.0 · nist-ir-8547 · pci-dss-4.0<br/>bsi-tr-02102 · ncsc-uk · asd-ism · anssi-guide-pqc<br/>eu-pqc-roadmap · canada-cccs<br/>us-eo-14412 · nsa-pqc-immediate-actions"] --> EXIT["Exit code<br/>0 clean · 1 policy · 2 error"]
```

The orchestrator runs every selected engine, merges their findings, and
dedupes by algorithm and location. A finding reported by more than one engine
counts as corroborated and gets more weight. Each finding is then classified
(quantum-vulnerable, weakened, deprecated, resistant or safe) and given a
target PQC algorithm, a harvest-now-decrypt-later (HNDL) urgency and a
migration-effort estimate. External engines are separate projects with their
own licenses. The scanner never bundles them and only discovers them on
`PATH` or in `~/.oqs/cache/engines/`.

<details>
<summary><b>Engines in detail</b></summary>

<br>

| Engine | Tier | Runs when | What it looks at |
|---|---|---|---|
| `config-scanner` | embedded | always | YAML, JSON, `.properties`, `.env`, TOML, XML, INI, HCL, plus nginx/Apache/sshd/krb5/IPsec crypto directives |
| `keyfile` | embedded | always | PEM/DER private keys, public keys, certificates and OpenSSH keys checked into the tree |
| `astgrep` | external | `ast-grep` on `PATH` | AST pattern rules. The bundled rule packs cover Go, Java, JavaScript/TypeScript, Python, Rust, C#, C and C++ (OpenSSL). |
| `semgrep` | external | `semgrep` on `PATH` **and** named with `--engine` | Taint rules for Go, Java, JavaScript/TypeScript and Python (key sizes, keygen calls); a `semgrep-rules/` pack in `--engines-dir` replaces them. Not part of the default engine set. |
| `cipherscope`, `cryptoscan` | external | binary installed | Pattern scanners for many languages |
| `cryptodeps`, `syft`, `cdxgen` | external | binary installed | Dependency/SBOM crypto inventory |
| `cbomkit-theia` | external | binary installed | Certificates, private keys and `openssl.cnf` TLS settings in a directory tree |
| `binary-scanner` | embedded | `--scan-type binary\|all` | JAR, Go binaries, Python wheels, ELF/PE/Mach-O, .NET. `--binary-path` narrows it to specific files. |
| `tls-probe` | embedded | `--tls-targets` | Live TLS handshake, negotiated group, certificate key and signature algorithm |
| `ssh-probe` | embedded | `--ssh-targets` | SSH banner and KEXINIT: `mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com` and other PQ KEX names |
| `ct-lookup` | embedded | `--ct-lookup-targets` / `--ct-lookup-from-ech` | Certificate Transparency (crt.sh) signing algorithms |
| `zeek-log` | embedded | `--zeek-ssl-log` / `--zeek-x509-log` | Zeek `ssl.log` / `x509.log` (TSV, JSON or `.gz`) |
| `suricata-log` | embedded | `--suricata-eve` | Suricata `eve.json` (plain or `.gz`) |

`oqs-scanner engines install` downloads ast-grep and syft from their upstream releases and checks each against a pinned SHA-256. cipherscope, cryptoscan, cryptodeps and cbomkit-theia are separate open-source projects; `engines install <name>` prints the upstream install command for the release the manifest names. CI runs the scanner's adapters against those releases (cipherscope 0.3.0, cryptoscan 1.5.0, cryptodeps 1.3.1, cbomkit-theia 1.1.2) on every change; the cbomkit-theia adapter is exercised there only.

Three things the adapters decide for you:

- cryptoscan runs with `--no-config` and `--include-quantum-safe`: a `.cryptoscan.yaml` in the scanned tree cannot hide findings, and AES and SHA-2 uses are inventoried. Inline `cryptoscan:ignore` comments still apply.
- cryptodeps runs with `--offline`, so a scan makes no network requests and uses the package database built into the binary. Run `cryptodeps update` yourself to download the larger one. It reads `go.mod`, `package.json`, `requirements.txt`, `pyproject.toml` and `pom.xml`.
- cbomkit-theia is run as `cbomkit-theia dir <path>`; it creates `~/.cbomkit-theia/config.yaml` on first use and honours a `.cbomkitignore` in the scanned directory.

Pick a subset with `--engine config-scanner,keyfile`; the list replaces the
default set, so to add semgrep name it next to the engines you want
(`--engine astgrep,semgrep,config-scanner,keyfile`). `oqs-scanner engines list`
shows what is installed, and `oqs-scanner engines doctor` shows install hints
for anything missing.

</details>

## What you get

**Findings with a fix attached.** Every vulnerable or deprecated finding maps
to a replacement, and the mapping is key-size aware:

| What you have | Replace with | Standard |
|---|---|---|
| RSA-2048/3072 signatures, ECDSA P-256/P-384 | ML-DSA-65 | FIPS 204 |
| RSA-4096+ signatures, ECDSA P-521 | ML-DSA-87 | FIPS 204 |
| ECDH P-256 / X25519 / DH key exchange | ML-KEM-768 (hybrid X25519MLKEM768 in TLS) | FIPS 203 |
| ECDH P-384+ / X448 key exchange | ML-KEM-1024 | FIPS 203 |
| MD5, SHA-1 | SHA-256 or stronger | — |
| DES, 3DES, RC4 | AES-256-GCM | — |
| AES-128 | AES-256 | — |

JSON, SARIF (`properties`) and HTML output carry before/after **migration
snippets** for Go, Python, Java, Rust, Swift, JavaScript, TypeScript, C, C++
and C#, and for nginx, Apache and HAProxy configs.

**Quantum Readiness Score (QRS).** A 0–100 score with a letter grade
(A+ ≥ 95, A ≥ 85, B ≥ 70, C ≥ 50, D ≥ 30, otherwise F). It counts each
(algorithm, file) once, so it scales with codebase size instead of collapsing
to 0 on large repos. Any critical quantum-vulnerable finding caps the score at
84 (B), and any vulnerable one at 94 (A); PQC-safe usage earns a small bonus.
When source files are present but no source-code engine ran, the score covers
only config, key files and dependencies: it is marked partial, gets no letter
grade (`N/A`), and a `minQRS` policy fails rather than pass on it. Set
`--data-lifetime-years N` or `--sector medical|finance|state|gov|infra|telecom|code|generic`
to weigh harvest-now-decrypt-later risk for long-lived data. Findings in
test, fixture, example and generated files are reported and marked
(`testFile` / `generatedFile`), but by default they are not scored and do not
fail `--fail-on`, the policy or `--compliance`; `--include-tests` counts them.
A Python `hashlib` call that passes `usedforsecurity=False` is reported as an
informational non-security use and is not scored either.

**Crypto-agility.** The QRS says how much quantum-vulnerable cryptography
you have; the agility report says how hard it is to swap. NIST CSWP 39
(*Considerations for Achieving Crypto Agility*) defines crypto agility as the
ability to replace algorithms in protocols, applications and infrastructure
without disrupting operations, and RFC 7696 (BCP 201) asks for algorithm
identifiers, negotiation and a transition path. CSWP 39 leaves a maturity
model to future work, so the scanner does not invent a level: it reports five
independent dimensions, each a 0–100 sub-score with the counts and locations
behind it.

| Dimension | What is measured | Evidence used |
|---|---|---|
| Algorithm indirection | Share of crypto call sites whose algorithm comes from configuration or a runtime value rather than a literal | per-finding `algorithmSource`: `hardcoded`, `variable`, `config`, `negotiated`, `library-default`, `unknown` |
| Negotiation & hybrid readiness | Share of negotiation points that offer a hybrid ML-KEM key exchange | probed TLS/SSH endpoints, key-exchange lists in configs (`ssl_ecdh_curve`, `Groups`, `KexAlgorithms`, Go `CurvePreferences`), settings and code that exclude TLS 1.3 |
| Library PQC readiness | Share of crypto libraries at a version that ships ML-KEM / ML-DSA | dependency versions against a table of first PQC-capable releases (OpenSSL 3.5, Go 1.24, JDK 24, Bouncy Castle 1.79, OpenSSH 10.0, liboqs 0.12, rustls 0.23.27, .NET 10) |
| Size headroom | Share of fixed-size buffers and columns on crypto data paths that can hold PQC keys, signatures and ciphertexts | impact-graph constraints |
| Inventory coverage | Which layers were scanned: code, dependencies, binaries, config, network | engines that ran |

A dimension the scan could not observe is reported as **not assessed** with
the reason and stays out of the overall score (the mean of the assessed
dimensions) — it is never given a number. The report ends with up to five
concrete actions, for example *"Upgrade Bouncy Castle (bcprov) 1.78 to >=
1.79"* or *"Add X25519MLKEM768 as the first entry of ssl_ecdh_curve at
deploy/nginx.conf:7"*.

The report is the `agility` object in JSON, a section in the HTML report, a
short block in the table summary, `oqs:agility:*` run properties in SARIF and
metadata properties in the CBOM. Each finding carries `algorithmSource`
(`oqs:algorithmSource` in SARIF/CBOM, a CSV column), and CBOM library
components carry `oqs:pqcReady` / `oqs:pqcMinVersion`. To gate CI on it, pass
`--min-agility N` or set `policy.minAgility` in `.oqs-scanner.yaml`; a scan
with nothing to assess passes.

**Compliance gates.** Running with `--compliance` adds a pass/fail section
per framework, and the exit code follows `--ci-mode`. Here is the same demo
directory checked against CNSA 2.0 (real output, trimmed). Algorithms that
are already broken fail now; migrations due in 2030 or later are warnings
until their date passes:

```text
$ oqs-scanner scan --path . --compliance cnsa-2.0
...
CNSA 2.0 Compliance: FAIL (4 violations, 9 warnings)
  FAIL [cnsa2-quantum-vulnerable] MD5 is deprecated and not approved for CNSA 2.0; migrate to an approved PQC algorithm (app/tokens.py:16)
  FAIL [cnsa2-quantum-vulnerable] 3DES is deprecated and not approved for CNSA 2.0; migrate to an approved PQC algorithm (deploy/nginx.conf:6)
  ...
  WARN [cnsa2-quantum-vulnerable] RSA-2048 is quantum-vulnerable and not approved for CNSA 2.0; migrate to an approved PQC algorithm (app/tokens.py:8)
  WARN [cnsa2-quantum-vulnerable] X25519 is quantum-vulnerable and not approved for CNSA 2.0; migrate to an approved PQC algorithm (deploy/nginx.conf:7)
  WARN [cnsa2-symmetric-key-size] CNSA 2.0 requires AES-256 (or equivalent 256-bit symmetric); AES-128-GCM has insufficient key size — upgrade to AES-256 (deploy/nginx.conf:6)
Exit 1: cnsa-2.0 FAIL (4 violations, 9 warnings). Use --ci-mode advisory to report without failing.
```

To fail on the warnings too, set `OQS_COMPLIANCE_STRICT=1` (or pass
`--compliance-strict` to `check` and `compliance-report`).

## Reference

<details>
<summary><b>Output formats</b> — <code>--format table|json|csv|sarif|cbom|html|junit|github|gitlab-sast|gitlab-codequality</code></summary>

<br>

```bash
oqs-scanner scan --path . --format table     # terminal table (default)
oqs-scanner scan --path . --format json      # full findings, migration snippets
oqs-scanner scan --path . --format csv       # RFC 4180, CRLF, formula-injection hardened
oqs-scanner scan --path . --format sarif     # SARIF 2.1.0 for GitHub code scanning / IDEs
oqs-scanner scan --path . --format cbom      # CycloneDX 1.7 CBOM
oqs-scanner scan --path . --format html      # standalone HTML report
oqs-scanner scan --path . --format junit     # JUnit XML, one test case per finding
oqs-scanner scan --path . --format github    # GitHub Actions ::error / ::warning annotations
oqs-scanner scan --path . --format gitlab-sast          # GitLab security report
oqs-scanner scan --path . --format gitlab-codequality   # GitLab Code Quality report
```

- `--output FILE` writes to a file instead of stdout. `cyclonedx` is an alias
  for `cbom`.
- `--output-format format=path` (repeatable) writes more reports from the
  same scan: `--format sarif --output oqs.sarif --output-format json=oqs.json`.
- Every finding has a `ruleId` (keyed by algorithm family, for example
  `OQS-ALG-RSA`) and a `fingerprint` that survives line shifts and does not
  depend on the checkout path or on which engines ran. `--baseline` matches
  on it. JSON paths are relative to `target`.
- The table hides quantum-safe and info findings behind a count; `--all`
  lists them, `--min-severity` hides lower severities (display only), and
  `--explain` prints the fix, target algorithm and a migration example under
  each finding.
- `--sign-cbom` wraps the CBOM in an envelope signed with an ephemeral
  Ed25519 key. It is an integrity checksum only, not provenance: the public
  key ships inside the envelope, so anyone who edits the CBOM can re-sign it.
  CycloneDX tools need the plain `--format cbom` output.
- The CBOM `serialNumber` is a random UUID per scan. Set `SOURCE_DATE_EPOCH`
  for reproducible output (fixed timestamp, content-derived serial number).
- SARIF is tuned for GitHub code scanning: rules carry `security-severity`,
  fingerprints do not depend on the checkout path, quantum-safe and info
  findings are omitted, and at most 5000 results are emitted, most severe
  first (`OQS_SARIF_MAX_RESULTS` changes the cap). Use JSON, CSV or CBOM for
  the complete inventory.
- In CSV, values that start with `=`, `+`, `-`, `@`, tab or CR get a `'`
  prefix so spreadsheets do not run them as formulas.

</details>

<details>
<summary><b>Scan flags</b> — scope, performance, scoring</summary>

<br>

| Flag | What it does |
|---|---|
| `--path DIR` | Directory to scan; also accepted as an argument (`scan ./services/api`). Defaults to the current directory. |
| `--scan-type source\|binary\|all` | `source` (default) runs the file engines. `binary` runs only the binary scanner, and `all` runs everything. |
| `--binary-path PATH` | Binary artifacts to scan (repeatable; needs `--scan-type binary` or `all`) |
| `--quick` | Fast pass: only the Tier 1 pattern/AST engines (skips taint, SBOM, binary engines and the impact graph) |
| `--engine a,b` | Run only the named engines (default: all available ones except semgrep, which runs only when named) |
| `--require-source-engine` | Exit 2 when source files are present but no source-code engine is available |
| `--exclude "vendor/**"` | Glob patterns to skip |
| `--include-vendored` | Also scan the directories skipped by default (`node_modules`, `vendor`, `third_party`, `dist`, `build`, `target`, `__pycache__`, `.git`, `.venv`, `venv`, `*.min.js`) |
| `--include-tests` | Count findings in test, fixture, example and generated files toward the score, `--fail-on`, policy and `--compliance` (default: reported and marked only) |
| `--max-file-mb 50` | Skip files larger than this |
| `--timeout 300` | Scan timeout in seconds (0 = none) |
| `--incremental` / `--no-cache` / `--cache-path` | Re-scan only changed files using a local cache, or force a full scan |
| `--impact-graph` / `--impact-max-hops` | Forward impact analysis (on by default) |
| `--data-lifetime-years N` | Data shelf life for HNDL and QRS weighting (must be > 0 when set) |
| `--sector NAME` | Shelf-life preset: `medical`=30y, `finance`=7y, `state`=50y, `gov`=25y, `infra`=20y, `telecom`=10y, `code`=5y, `generic`=10y |
| `--no-config` | Ignore `.oqs-scanner.yaml` in the scanned repo (use in CI) |
| `--offline` | Turn off the TLS probe, SSH probe and CT lookup. `--webhook-url`, `--upload` and `--remote-cache` still connect if you set them. |
| `--all` / `--min-severity LEVEL` / `--explain` | Table display: list safe and info findings too, hide findings below a severity, print the recommended fix under each finding |
| `-q`, `--quiet` / `--verbose` | Print only results, warnings and errors, or more detail (per-engine timings and counts) on stderr |

</details>

<details>
<summary><b>Network flags</b> — TLS, SSH, Certificate Transparency, Zeek, Suricata</summary>

<br>

**TLS probe**

```bash
oqs-scanner scan --path . --tls-targets api.example.com:443,db.internal:8443
oqs-scanner scan --path . --tls-targets api.example.com:443 \
    --enumerate-groups --enumerate-sigalgs --detect-server-preference --max-probes-per-target 50
```

| Flag | What it does |
|---|---|
| `--tls-targets host:port,...` | Endpoints to probe |
| `--tls-strict` | Refuse private/loopback IPs (default on; `--tls-strict=false` to allow) |
| `--tls-insecure` | Skip certificate verification |
| `--deep-probe` | Hand-crafted ClientHellos that test PQC group codepoints the Go runtime cannot offer |
| `--enumerate-groups` | Probe each of 13 TLS groups (classical, hybrid, pure ML-KEM, legacy Kyber) |
| `--enumerate-sigalgs` | Probe each signature scheme, including ML-DSA |
| `--detect-server-preference` | Find out whether the server enforces its own group order |
| `--max-probes-per-target N` | Cap on TCP connections per target (0 = default 30) |
| `--skip-tls12-fallback` | Skip the TLS 1.2 downgrade check for PQC-capable targets |
| `--skip-dual-cert-probe` | Skip the check for an ML-DSA certificate held next to the classical one (one extra connection per TLS 1.3 target) |
| `--detect-ech` | Opt-in Encrypted Client Hello detection via DNS HTTPS RR. It is off by default because the query reveals the hostname to the resolver. |

Findings carry the negotiated group (`negotiatedGroupName`, `pqcPresent`),
handshake-size class, accepted groups and signature algorithms, and the
certificate's key and signature algorithm. ML-DSA and SLH-DSA certificate
OIDs are recognized. TLS targets cannot be set from `.oqs-scanner.yaml`,
which prevents SSRF through a malicious repo config.

**SSH, CT and passive logs**

| Flag | What it does |
|---|---|
| `--ssh-targets host:22,...` | Read SSH KEXINIT and report PQ and classical KEX algorithms |
| `--ssh-strict` | Refuse private/loopback IPs for SSH |
| `--ct-lookup-targets host,...` | Query crt.sh for certificate signing algorithms |
| `--ct-lookup-from-ech` | Feed ECH-enabled hosts found by the TLS probe into CT lookup |
| `--zeek-ssl-log FILE` / `--zeek-x509-log FILE` | Ingest Zeek logs (TSV, JSON or `.gz`) |
| `--suricata-eve FILE` | Ingest Suricata `eve.json` (plain or `.gz`) |

`contrib/zeek/oqs-pqc-key-share.zeek` adds the TLS `key_share` group to Zeek
logs, and `contrib/suricata/oqs-tls.yaml` turns on the TLS metadata Suricata
needs.

</details>

<details>
<summary><b>CI flags and exit codes</b></summary>

<br>

| Flag | What it does |
|---|---|
| `--compliance id[,id]` | Enforce one or more frameworks, or `all` |
| `--policy FILE` | Enforce a central [policy file](#policy-file). It replaces the policy in `.oqs-scanner.yaml` and still applies with `--no-config`. |
| `--baseline FILE` | An earlier `--format json` or `sarif` report. Findings already in it are marked `unchanged` and are not evaluated by `--fail-on`, policy or `--compliance`; only new findings can fail the run. A report from a version with an older fingerprint format is rejected. |
| `--ci-mode blocking\|advisory\|silent` | `blocking` (default) exits 1 on violations. `advisory` warns and exits 0. `silent` prints no policy output and exits 0. |
| `--fail-on critical\|high\|medium\|low` | Exit 1 if any finding is at or above this severity |
| `--min-agility N` | Exit 1 if the crypto-agility score (0–100) is below `N`; also `policy.minAgility` in the config file |
| `--webhook-url https://...` | POST the JSON results when the scan finishes |
| `--upload`, `--api-key`, `--remote-cache`, `--remote-cache-branch` | Optional OQS platform integration |

| Exit code | Meaning |
|---|---|
| `0` | Scan completed and no policy violations |
| `1` | Scan completed, but `--fail-on`, the policy, `--min-agility` or a blocking compliance check failed |
| `2` | The scan itself failed (bad path or flag, config error, all engines failed, or `--require-source-engine` with no source engine) |

Findings in test, fixture, example and generated files, and declared
non-security uses (`usedforsecurity=False`), do not fail any of these gates;
`--include-tests` brings the former back in. Inside GitHub Actions a run
with `--fail-on` also prints `::error` annotations (`::warning` in advisory
mode) for the findings that fail it.

`oqs-scanner diff` scans only changed files: `--base REF`, `--staged`
(pre-commit) or `--changed-files FILE`, and `--changed-lines-only` keeps only
findings on added or modified lines.

</details>

<details>
<summary><b>Policy file</b> — your own rules, applied to a scan or a saved report</summary>

<br>

<a id="policy-file"></a>A policy file holds the keys of the `policy:` section of
`.oqs-scanner.yaml` at the top level: `failOn`, `allowedAlgorithms`,
`blockedAlgorithms`, `requirePQC`, `maxQuantumVulnerable`, `minQRS`,
`minAgility` and `rules`. A rule is a match plus a severity. Every finding it
matches is a `rule:<id>` violation that fails the run.

```yaml
# org-policy.yaml
failOn: critical
rules:
  - id: no-small-rsa
    advisory: "internal crypto standard 4.2"   # shown in the violation
    match:
      algorithm: [RSA]          # also matches RSA-2048, RSA-PSS, ...
      keySizeBelow: 3072
  - id: no-p256-in-app
    severity: medium            # critical | high (default) | medium | low
    match:
      curve: [P-256]            # also matches secp256r1 and prime256v1
      path: ["app/**"]
```

Match fields are `algorithm`, `primitive`, `curve`, `keySizeBelow`,
`quantumRisk`, `path` and `source` (engine names). Every field you set must
match; any entry within a list is enough.

```bash
oqs-scanner scan --path . --no-config --policy org-policy.yaml
oqs-scanner check --report inventory.json --policy org-policy.yaml   # no rescan
oqs-scanner check --report inventory.json --compliance us-eo-14412 --format json
```

`check` reads a report written by `scan --format json`, applies the same
gates as `scan` and exits 1 when the policy or a framework fails. It does
not read the scanned repository's `.oqs-scanner.yaml`.

</details>

<details>
<summary><b>Compliance frameworks</b> — what the scanner enforces today</summary>

<br>

| ID | Authority | Highlights of the rule set |
|---|---|---|
| `cnsa-2.0` | NSA (US NSS) | ML-KEM-1024 and ML-DSA-87 only. SLH-DSA, HashML-DSA and HQC excluded. AES-256 and SHA-384/512 minimums. Hybrid below ML-KEM-1024 rejected. Violations due in 2030/2033 are warnings until the date passes; broken algorithms (MD5, SHA-1, DES, RC4, …) fail now. |
| `nist-ir-8547` | NIST (US federal) | Quantum-vulnerable public-key algorithms flagged for the 2030 deprecation / 2035 disallow transition. Warnings until the 2030 date passes; algorithms already disallowed under SP 800-131A fail now. |
| `pci-dss-4.0` (alias `pci-dss-4.0.1`) | PCI SSC | Req. 4.2.1 strong cryptography (broken/weak algorithms fail) and Req. 12.3.3 cryptographic-inventory evidence |
| `bsi-tr-02102` | BSI (Germany) | Accepts FrodoKEM, Classic McEliece and HQC alongside NIST PQC. Warns when a KEM is not hybrid. |
| `ncsc-uk` | NCSC (UK) | FIPS 203/204/205 approved, classical public-key flagged |
| `asd-ism` | ASD (Australia) | Highest grade only (ML-KEM-1024, ML-DSA-87). AES-256 and SHA-384+ minimums. |
| `anssi-guide-pqc` | ANSSI (France) | Hybrid PQC + classical expected for key establishment (warn) |
| `eu-pqc-roadmap` | NIS Cooperation Group (EU) | Coordinated Implementation Roadmap: inventory and first steps by end-2026, high-risk systems by 2030, the rest by 2035 as far as feasible |
| `canada-cccs` | CCCS (Canada) | ITSM.40.001: departmental plans by April 2026, high-priority systems by end-2031, remaining systems by end-2035 |
| `us-eo-14412` | White House / OMB (US federal) | EO 14412 and OMB M-26-15, read for high-value assets: post-quantum key establishment by end-2030, signatures by end-2031, TLS 1.3 by 2030-01-02. Migrations due on those dates are warnings until the date passes; classically deprecated algorithms and SSL/TLS 1.0–1.1 fail now. |
| `nsa-pqc-immediate-actions` | NSA | Six-action checklist: inventory, TLS 1.3 with post-quantum or hybrid key exchange, certificate reissue, PQC-capable library versions. Firmware signing and non-upgradable equipment are not evaluated. |

```bash
oqs-scanner scan --path . --compliance all
oqs-scanner compliance-report --path . --compliance pci-dss-4.0,ncsc-uk --output report.md
```

Violations carry a rule ID and a severity (`error` or `warn`). Frameworks
often disagree. `X25519MLKEM768` satisfies BSI's and ANSSI's hybrid
guidance, but fails CNSA 2.0 (`cnsa2-hybrid-sub-1024`) and ASD ISM
(`asd-hybrid-sub-1024`). `compliance-report` writes one markdown report per
framework, joined with `---`. Both commands evaluate production code only
unless you pass `--include-tests`.

</details>

<details>
<summary><b>GitHub Action and GitLab CI</b></summary>

<br>

```yaml
name: PQC scan
on: [pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0              # optional: in diff mode the action fetches the base branch tip itself
      - name: OQS Scanner
        id: scan
        uses: jimbo111/open-quantum-secure@v2     # floating major tag; pin a release (v2.2.1) or a commit SHA to freeze
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        with:
          path: '.'
          mode: 'diff'                # or 'full'; diff compares against the PR base branch (input 'base' overrides)
          format: 'sarif'
          compliance: 'cnsa-2.0,nist-ir-8547'   # any IDs from the table above, or 'all'
          ci-mode: 'advisory'         # switch to 'blocking' once you are ready to gate merges
          data-lifetime-years: '10'   # set a positive value; '0' is rejected by the CLI
          pr-comment: 'true'
      # The action writes SARIF; this step uploads it to the Security tab.
      - name: Upload SARIF
        if: always() && steps.scan.outputs.sarif-path != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-path }}
          category: oqs-quantum-crypto
```

Inputs: `path`, `mode` (`full`/`diff`), `base`, `baseline`, `exclude`,
`extra-args`, `format`, `fail-on`, `no-config` (default `true`),
`upload-sarif`, `pr-comment`, `compliance`, `ci-mode`, `data-lifetime-years`,
`webhook-url`, `tls-targets`, `tls-insecure`, `tls-strict`, `api-key`.
Outputs: `quantum-readiness-score`, `finding-count`, `critical-count`,
`quantum-vulnerable-count`, `new-finding-count`, `json-path`, `cbom-path`,
`sarif-path`. The action image ships ast-grep, so CI runs get source-code
coverage without extra setup; semgrep is in the image too but runs only when
`extra-args` names it with `--engine`. The step summary shows the headline
numbers and the top findings (new ones when `baseline` is set).

**GitLab CI**

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/jimbo111/open-quantum-secure/main/.gitlab-ci-template.yml'

oqs-scan:
  extends: .oqs-scanner
  variables:
    OQS_FORMAT: "sarif"
    OQS_COMPLIANCE: "cnsa-2.0"
    OQS_MR_NOTE: "true"     # post a merge-request note
```

The template also takes `OQS_SCAN_PATH`, `OQS_MODE`, `OQS_DIFF_BASE`,
`OQS_FAIL_ON`, `OQS_CI_MODE`, `OQS_NO_CONFIG` (default `true`), `OQS_EXCLUDE`,
`OQS_BASELINE`, `OQS_WEBHOOK_URL` and `OQS_DATA_LIFETIME_YEARS`, and writes
GitLab SAST and Code Quality reports next to the SARIF file.

**pre-commit**

```yaml
repos:
  - repo: https://github.com/jimbo111/open-quantum-secure
    rev: <tag or commit>
    hooks:
      - id: oqs-scanner            # builds from source (needs Go); oqs-scanner-system uses the binary on PATH
```

The hook runs `oqs-scanner diff --staged --quick --fail-on high
--changed-lines-only`: it fails the commit when a staged line introduces a
high or critical finding.

</details>

<details>
<summary><b>Other commands</b></summary>

<br>

```bash
oqs-scanner diff --path . --base main            # PR mode: scan only files changed since a ref
oqs-scanner diff --staged --fail-on high         # pre-commit: scan the staged files
oqs-scanner compliance-report --compliance all   # markdown compliance report
oqs-scanner check --report scan.json --policy p.yaml   # re-gate a saved report, no rescan
oqs-scanner inventory diff old.json new.json     # findings added and resolved (table, json, csv)
oqs-scanner dashboard                            # local dashboard on http://127.0.0.1:8899
oqs-scanner trends  --project my-org/my-repo     # QRS trend over recent scans
oqs-scanner history --project my-org/my-repo     # scan history (~/.oqs/history/)
oqs-scanner engines list | doctor                # engine availability and health
oqs-scanner engines install <name> | update      # ast-grep, syft (checksum-pinned); others print their install command
oqs-scanner config init | show | set             # .oqs-scanner.yaml / ~/.oqs/config.yaml
oqs-scanner login | logout | whoami | apikey     # optional OQS platform account
oqs-scanner upload --cbom cbom.json              # upload a CBOM to the platform
oqs-scanner version
```

The dashboard listens on loopback only by default (`--addr` changes that). It
reads local history only and sends no telemetry.

`--engines-dir DIR` (or `OQS_ENGINES_DIR`) points every command at a
directory of engine binaries and extra rule packs. The directory must be
outside the scanned path, and the working directory is never searched
implicitly.

</details>

<details>
<summary><b>FAQ</b></summary>

<br>

**Why did my scan find nothing in my source code?**
Source analysis needs a source engine on `PATH`: ast-grep, cipherscope or
cryptoscan (semgrep runs only when named with `--engine`), or the container
image, which ships ast-grep. Without one the scan prints `WARNING: SOURCE
CODE WILL NOT BE ANALYZED`, marks the readiness score partial, and lists the
missing engines in a `Note:` line; `--require-source-engine` turns that into
exit code 2. Run `oqs-scanner engines doctor`.

**Does it send my code anywhere?**
No. Scans run locally. Outbound connections happen only for the probes you
request (`--tls-targets`, `--ssh-targets`), CT lookups (`--ct-lookup-*`),
`--webhook-url`, and the optional platform commands. `--offline` turns off
the probe and CT traffic.

**Why is TLS 1.2 or AES-128 flagged?**
TLS 1.2 cannot negotiate the ML-KEM hybrid groups, so its key exchange is
quantum-vulnerable. Grover's algorithm weakens AES-128, and CNSA 2.0 and ASD
require AES-256.

**Is X25519MLKEM768 "safe"?**
It is the IETF hybrid that TLS 1.3 stacks now deploy (RFC 10024), and the
scanner treats it as PQC. Some frameworks still want ML-KEM-1024 (CNSA 2.0,
ASD), and `--compliance` shows where it falls short.

**What is the CBOM good for?**
CycloneDX is standardized by Ecma as ECMA-424. A CBOM gives auditors and
CBOM-aware tools a machine-readable inventory of every
algorithm, key, certificate and protocol, with its location and
quantum-security level.

</details>

## PQC migration timeline (as of 2026-12)

General context for planning. This is **not** what the scanner enforces: the
[compliance table](#reference) above is the authoritative list of what the
code checks today.

| Who | Milestone | Date |
|---|---|---|
| **NIST** | FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA final [^fips] | Aug 2024 |
| | SP 800-227, *Recommendations for KEMs*, final [^sp800227] | 2025-09-18 |
| | IR 8547 final: quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH) **deprecated after 2030, disallowed after 2035** [^ir8547] | published 2026-10-27 |
| | FIPS 206 FN-DSA (Falcon) and FIPS 207 HQC-KEM: **pending**, not yet final [^pending] | expected 2026–2027 |
| **US federal** | EO 14412: PQ key establishment by 2030-12-31 and PQ signatures by 2031-12-31 for high-value assets and high-impact systems [^eo] | signed 2026-06-22 |
| | EO 14412: proposed FAR rule requiring covered contractors to comply with PQC FIPS [^eo] | 2030-12-31 |
| | ONCD / NSA / CISA joint statement: recent advances "do not present an immediate and widespread threat"; accelerate the EO 14412 transition. No new deadlines or algorithms [^joint] | 2026-12-02 |
| **NSA CNSA 2.0** (US NSS) | Exclusively CNSA 2.0 for software/firmware signing and traditional networking equipment [^cnsa] | 2030 |
| | Exclusively CNSA 2.0 for web browsers/servers, cloud services, operating systems, niche equipment, custom and legacy apps [^cnsa] | 2033 |
| | CNSSP 15: new NSS acquisitions must be CNSA 2.0 compliant [^cnssp] † | from 2027-01-01 |
| | All NSS quantum-resistant (NSM-10) [^cnsa] | 2035 |
| **UK NCSC** | Discovery and migration plan → priority migrations done → all migration complete [^ncsc] | 2028 / 2031 / 2035 |
| **EU** (NIS Cooperation Group) | Start transitioning and national roadmaps → high-risk and critical infrastructure → everything else [^eu] | end-2026 / end-2030 / end-2035 |
| **Canada** (CCCS ITSM.40.001) | Departmental migration plans → high-priority systems → remaining systems [^ca] | Apr 2026 / end-2031 / end-2035 |
| **Australia** (ASD ISM) | Stop using traditional asymmetric crypto (RSA, DH, ECDH, ECDSA) [^asd] | end-2030 |
| **Germany** (BSI TR-02102-1) | Hybrid PQC recommended for key establishment. Stand-alone classical key exchange not recommended after end-2031 [^bsi] † | end-2031 (unverified) |
| **France** (ANSSI) | PQC required for product qualification. Buying non-PQC products no longer considered reasonable [^anssi] | 2027 / 2030 |
| **IETF** | RFC 10024: TLS hybrid groups `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` [^rfc10024] | 2026 |
| | RFC 10042: SSH `mlkem768x25519-sha256` (OpenSSH 10.0 default) [^rfc10042] † | 2026 |
| | RFC 9881 ML-DSA and RFC 9935 ML-KEM in X.509 certificates [^x509] | 2025-10 / 2026-03 |

<sub>† Confirmed only through secondary reporting. The primary document could not be retrieved when this table was compiled (2026-12). Check the linked source before relying on the date.</sub>

[^fips]: NIST CSRC, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
[^sp800227]: NIST, [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).
[^ir8547]: NIST, [IR 8547, *Transition to Post-Quantum Cryptography Standards*](https://csrc.nist.gov/news/2026/transition-to-pqc-standards-nist-ir-8547) ([PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)). The final drops the draft's earlier 2035 cutoff for 128-bit-strength keys, so every strength is deprecated after 2030. That detail comes from secondary summaries ([CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)).
[^pending]: NIST, [FIPS 206 FN-DSA presentation](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon), [HQC selection (Mar 2025)](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption), [FIPS 207 HQC-KEM presentation](https://csrc.nist.gov/Presentations/2025/fips-207-hqc-kem).
[^eo]: The White House, [Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks*](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/), Sec. 4(b) and 6(c); also in the [Federal Register](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks). Dates checked against the order's text (2026-12). The order does not mention TLS; the TLS 1.3 date the scanner checks comes from EO 14306.
[^joint]: The White House, *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities* (ONCD, NSA, CISA), 2026-12-02. Read from the published PDF.
[^cnsa]: NSA, [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF). This replaces the earlier README summary of "key exchange by 2030, signatures by 2035"; the deadlines are set per system category.
[^cnssp]: Secondary: [postquantum.com, *CNSA 2.0 2027 procurement gate*](https://postquantum.com/cnsa-2-0/2027-procurement-gate/).
[^ncsc]: NCSC, [*Timelines for migration to post-quantum cryptography*](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines).
[^eu]: European Commission, [*Coordinated Implementation Roadmap for the Transition to PQC*](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography).
[^ca]: Canadian Centre for Cyber Security, [ITSM.40.001 roadmap](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001).
[^asd]: ASD, [*Planning for post-quantum cryptography*](https://www.cyber.gov.au/business-government/secure-design/planning-post-quantum-cryptography).
[^bsi]: Secondary: [Fraunhofer AISEC](https://www.aisec.fraunhofer.de/en/spotlights/Competence-Center-PQC/developments-in-pqc.html), [postquantum.com on TR-02102](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/). The 2031 date has not been checked against the BSI PDF.
[^anssi]: ANSSI, [*Post-quantum cryptography*](https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/post-quantum-cryptography/) and [FAQ](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/).
[^rfc10024]: [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) (formerly draft-ietf-tls-ecdhe-mlkem).
[^rfc10042]: Secondary: RFC metadata mirror ([ftp.ripe.net](https://ftp.ripe.net/rfc/rfc10042.json)), formerly draft-ietf-sshm-mlkem-hybrid-kex.
[^x509]: [RFC 9881](https://www.rfc-editor.org/info/rfc9881), [RFC 9935](https://www.rfc-editor.org/info/rfc9935).

## Contributing

PRs are welcome. Run `go test -race ./...` before submitting (Go 1.25+).
Report security issues privately, as described in [SECURITY.md](SECURITY.md). To
regenerate the README art after a CLI output change, see
[`docs/assets/README.md`](docs/assets/README.md).

## License

[MIT](LICENSE). External engines keep their own licenses and are never bundled.
