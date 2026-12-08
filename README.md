# qscan: Quantum-Readiness Scanner

[![CI](https://github.com/berkintekinn/qscan/actions/workflows/ci.yml/badge.svg)](https://github.com/berkintekinn/qscan/actions/workflows/ci.yml)

qscan measures where an organisation stands on the migration to post-quantum
cryptography (PQC). It has two halves:

- **TLS readiness.** For each endpoint it checks whether the server *supports*
  and whether it *prefers* hybrid post-quantum key exchange (X25519MLKEM768 and
  the other RFC 10024 groups). It also records which TLS versions are enabled
  and what certificate and chain the server presents. The results are turned
  into a threat-model-based score and written as an HTML, JSON or CSV report.
- **Crypto inventory.** It finds quantum-vulnerable algorithms (RSA, ECDSA,
  ECDH, DH, DSA, EdDSA) in source code, dependency manifests, certificates and
  key files, reports each one with its file and line, and exports a
  **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials).

These are the first two steps NIST asks organisations to take: find where
vulnerable algorithms are used, then plan their replacement.

![qscan demo](docs/demo.gif)

<sub>Real output, rendered by [`docs/make_demo.py`](docs/make_demo.py).</sub>

![HTML report](docs/report.png)

See [`examples/sample-report/report.html`](examples/sample-report/report.html)
for a real report covering 80 public sites.

## Why this matters: the threat model

- **Harvest now, decrypt later (HNDL).** An adversary can record encrypted
  traffic today and decrypt it once a cryptographically relevant quantum
  computer (CRQC) exists. Only the **key exchange** protects recorded traffic.
  If the session key came from classical (EC)DH, Shor's algorithm will
  eventually recover it.
- **Signatures are less urgent.** A certificate signature is checked only
  during the handshake. Forging it requires a CRQC *at connection time*, so
  recordings made today do not become vulnerable later. In addition, public
  CAs do not issue ML-DSA certificates yet.
- **Timeline.** NIST IR 8547 (final, October 2026), Tables 2 and 4, deprecates
  every quantum-vulnerable signature and key-establishment scheme after 2030
  and disallows them after 2035, regardless of key size. Section 4.1.2 adds
  that application guidance may require earlier migration of key
  establishment, because of HNDL.
- **The fix exists.** RFC 10024 defines hybrid groups (X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024) that pair ML-KEM (FIPS 203) with
  classical ECDH, and major browsers already offer X25519MLKEM768. For most
  sites the change is a TLS library upgrade plus a configuration line.

That is why qscan scores key exchange highest, and why a classical
certificate is treated as "expected today" rather than as negligence.

## Install

Requires Go 1.27 or later. qscan relies on the standard library's support for
all RFC 10024 hybrid groups and for ML-DSA certificates.

```sh
go install github.com/berkintekinn/qscan/cmd/qscan@latest
```

To build from source instead, run `git clone`, then `go build ./cmd/qscan`.

## Usage

### Probe one endpoint and see every handshake

```text
$ qscan tls github.com
== github.com (github.com:443)
   TLS version        TLS 1.3
   key exchange       X25519 (classical)
   PQ supported       no []
   PQ preferred       no
   ...
   handshakes:
     default                      yes     X25519
     pq-only:X25519MLKEM768       no      remote error: tls: handshake failure
     pq-only:SecP256r1MLKEM768    no      remote error: tls: handshake failure
     ...
```

Each handshake answers one question:

| Handshake | Client offers | Question answered |
|---|---|---|
| `default` | Go's defaults: hybrid PQ and classical key shares, TLS 1.2–1.3 | Which group does the server **prefer** when a browser-like client offers both? |
| `pq-only:<group>` | only that PQ group, TLS 1.3 | Does the server **support** this group at all? |
| `classical-only` | X25519, P-256, P-384, P-521 | Does it still accept purely classical key exchange? |
| `tls1.x-only` | a single protocol version | Is this version enabled? |

A server can support X25519MLKEM768 and still pick X25519 when the client
offers both. Browsers offer both, so that server's real traffic stays
exposed. qscan reports this case separately (finding `QS-KEX-002`).

### Scan a list, score it and write reports

```sh
qscan scan -i domains.txt -o out/           # out/report.html, report.json, report.csv
qscan scan -i tranco.csv -concurrency 5 -rate 2 -timeout 8s
qscan scan -i domains.txt -baseline last-month/report.json   # adds a "changes since baseline" section
qscan scan -i domains.txt -fail-under 70    # exit code 3 if the mean score is below 70
qscan diff old/report.json new/report.json
```

The input can be plain text (one target per line, `#` for comments), a CSV
with a `domain`, `host` or `target` column, or a headerless `rank,domain`
file such as a Tranco list.

### Mail servers (STARTTLS)

```sh
qscan tls submission://smtp.example.com     # SMTP on 587, upgraded with STARTTLS
qscan tls smtp://mx.example.com imap://mail.example.com pop3://mail.example.com
qscan tls smtps://… imaps://… pop3s://…     # implicit TLS on 465, 993, 995
```

The scheme picks the default port and whether a plaintext STARTTLS exchange
(RFC 3207, 3501, 2595) comes first. If that exchange fails, for example
because the server does not offer STARTTLS, the result is "unknown", never a
TLS refusal.

### Inventory a code repository

```sh
qscan repo ./my-service                         # human-readable table
qscan repo -format json ./my-service
qscan repo -format cbom -o cbom.json ./my-service   # CycloneDX 1.6 CBOM
qscan repo -fail-on-classical ./my-service      # exit 3 on vulnerable assets (tests and deps excluded)
```

Excerpt from the inventory of [paramiko](https://github.com/paramiko/paramiko)
([full output](examples/inventory-paramiko.txt)):

```text
paramiko/ecdsakey.py:270     source  EC      classical     medium  private_key = ec.generate_private_key(curve, backend=default_backend())
paramiko/kex_ecdh_nist.py:71 source  ECDH    classical     medium  K = self.P.exchange(ec.ECDH(), self.Q_C)
paramiko/kex_mlkem.py:88     source  ML-KEM  post-quantum  medium  self.mlkem_key = mlkem.MLKEM768PrivateKey.generate()
paramiko/rsakey.py:189       source  RSA     classical     medium  key = rsa.generate_private_key(
```

## Scoring methodology

Each target gets a score from 0 to 100 made of three weighted components. The
weights and points are defined in
[`internal/score/default.yaml`](internal/score/default.yaml), which also gives
the reasoning behind each value. Pass `-weights my.yaml` to override any of
them.

| Component | Weight | Points |
|---|---|---|
| Key exchange | 60 | PQ preferred 100 · PQ supported but not preferred 40 · classical only 0 |
| Certificate | 25 | ML-DSA/SLH-DSA 100 · strong classical (RSA ≥ 2048, ECDSA, Ed25519, SHA-2) 70 · weak (RSA < 2048, MD5/SHA-1) 0 |
| Protocol | 15 | TLS 1.3 without 1.0/1.1 100 · TLS 1.3 with 1.0/1.1 60 · TLS 1.2 max 10 · older 0 |

Grades: A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 35, otherwise F. With today's CA
ecosystem the best possible score is 92.5 (grade A). That requires
PQ key exchange, a strong classical certificate and no legacy TLS.

**Unknown is never guessed.** If a component could not be measured (for
example because of timeouts), it is left out and the remaining weights are
normalised; the target is then marked *partial*. If **key exchange** could
not be measured, the target gets **no score**, because a number without the
dominant factor would mislead. A handshake counts as refused only on a clear
signal: a TLS alert, a closed connection, or parameters the client never
offered. Timeouts and connection failures are reported as `unknown`.

Every finding has an ID, a severity, the evidence, why it matters, and what
to do. The findings are:

| ID | Severity | Finding |
|---|---|---|
| QS-KEX-001 | high | No post-quantum key exchange |
| QS-KEX-002 | medium | PQ supported but not preferred |
| QS-PROTO-001 | high | TLS 1.3 not supported (hybrid groups require it) |
| QS-PROTO-002 | low | TLS 1.0/1.1 enabled |
| QS-CERT-001 | low | Quantum-vulnerable certificate (expected today) |
| QS-CERT-002 | high | Classically weak certificate crypto |
| QS-CERT-003 | medium | Chain does not verify |
| QS-CERT-004 | low | Certificate expires within 30 days |

## Crypto inventory details

| Source | What is detected |
|---|---|
| Go | `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519`, `dsa`, `elliptic`, `x/crypto/curve25519`, `crypto/mlkem`, `crypto/mldsa` |
| Python | pyca/cryptography (incl. ML-KEM), PyCryptodome, paramiko key classes |
| Java / Kotlin | JCA `KeyPairGenerator` / `KeyFactory` / `KeyAgreement` / `Signature` / `Cipher` / `KEM.getInstance`, `ECGenParameterSpec` |
| JavaScript / TypeScript | Node `crypto.generateKeyPair`, `createECDH`, `createDiffieHellman`, `publicEncrypt`; WebCrypto algorithm names; node-forge |
| C / C++ | OpenSSL `RSA_*`, `EC_KEY_*`, `ECDSA_*`, `ECDH_*`, `DH_*`, `DSA_*`, `EVP_PKEY_CTX_new_*` |
| Any language | JOSE algorithm names `RS*`, `PS*`, `ES*` (RFC 7518) |
| Manifests | `go.mod`, `requirements*.txt`, `pyproject.toml`, `setup.py/cfg`, `Pipfile`, `package.json`, `pom.xml`, `build.gradle(.kts)`, `Cargo.toml` |
| Key material | PEM certificates and keys in any file, DER certificates, OpenSSH public keys, `openssh-key-v1` private keys |

- **Confidence.** Parsed certificates and keys are *high*. API calls are
  *medium*. An import is *low*, and is reported only when nothing else in the
  file shows how that algorithm is used. A dependency is *low* too, because a
  library being present proves it is available, not that it is used.
  General-purpose libraries (BouncyCastle, pyca/cryptography) are therefore
  classed `unknown`.
- **Key material is never output.** Only the algorithm, key size or curve,
  subject and expiry are recorded.
- **Safe on untrusted repositories.** All file access goes through `os.Root`,
  so symlinks cannot make the scanner read files outside the target
  directory. `node_modules`, `vendor`, `.git` and build output directories are
  skipped.
- **CBOM mapping.** Each distinct algorithm (family plus size, curve or
  parameter set) becomes one `cryptographic-asset` component. Its
  `evidence.occurrences` lists every file and line where it appears, and its
  `nistQuantumSecurityLevel` is 0 for classical algorithms or 1/2/3/5 for
  ML-KEM and ML-DSA parameter sets. Each certificate becomes a component that
  references its key and signature algorithm components, each key file
  becomes `related-crypto-material`, and crypto libraries become `library`
  components. The output is validated against the official CycloneDX 1.6
  JSON schema in the test suite. Examples:
  [paramiko](examples/cbom-paramiko.json) and
  [golang-jwt](examples/cbom-golang-jwt.json).

**Positioning.** IBM's [CBOMkit](https://github.com/cbomkit) produces CBOMs
using deeper, data-flow-aware static analysis for the languages it supports.
qscan's inventory is lighter: it is pattern- and parser-based, fast, needs no
build, and covers many languages and file types in one pass. It emits the
same CycloneDX 1.6 CBOM format, so its output can be used with CBOM tooling.
What qscan adds is the network half: it measures what a deployment
negotiates on the wire and scores it under an explicit HNDL threat model.

## Use in CI

As a GitHub Action:

```yaml
- uses: berkintekinn/qscan@main
  with:
    targets-file: monitoring/public-endpoints.txt   # only systems you are authorized to test
    fail-under: "75"
    repo-path: .
    fail-on-classical: "false"
```

The action builds qscan, writes the reports to `qscan-report/`, uploads them
as a workflow artifact, posts a summary to the job page and exposes the
`mean-score` output. With the CLI, the exit codes are 0 (ok), 1 (error) and
3 (policy failure: `-fail-under` or `-fail-on-classical`).

## Results from a real scan (December 2026)

The scan covered a hand-picked list of 50 popular global sites and 30 major
Turkish sites ([`examples/targets.txt`](examples/targets.txt)), from a single
vantage point in Turkey. It is a snapshot, not a ranking.

- **51 of 79 measurable sites (65%) negotiate hybrid PQ key exchange**, every
  one of them with X25519MLKEM768. The mean score is 69.0 (grade C). One
  Turkish host timed out from this vantage point and is reported as
  unknown, without a score.
- **The gap is regional.** Of the global sites, 40 of 50 use PQ key exchange.
  Of the Turkish sites, 11 of 29 measurable ones do, and 18 are classical
  only. Six of the seven major Turkish banks in the list are classical-only;
  three of those (and five other Turkish sites) do not offer TLS 1.3, which
  rules out PQ key exchange entirely until they upgrade.
- **No site serves a post-quantum certificate.** Every leaf key is RSA or
  ECDSA, as expected while public CAs cannot issue ML-DSA.
- **No site supported PQ without preferring it.** In this sample, every
  server that supports PQ also chooses it.
- **Notable variations.** google.com additionally accepts pure ML-KEM-1024.
  oracle.com accepts all four PQ groups. bing.com, office.com and live.com
  choose secp521r1 over X25519 when offered both, and support no PQ group.
  They (like cisco.com) reset the connection on PQ-only hellos instead of
  sending a TLS alert.
- 13 sites still accept TLS 1.0 or 1.1.

### A second vantage point

The [`Second vantage point`](.github/workflows/vantage.yml) workflow rescans
the same list from a GitHub-hosted runner (Azure West US 3) and diffs it
against the report above ([`examples/vantage-us-west`](examples/vantage-us-west)).
Two hosts differ:

- **www.halkbank.com.tr** negotiated secp256r1, with no PQ group at all, in
  that US scan, while every scan from Turkey got X25519MLKEM768 with the same
  certificate. It was not a stable regional difference: three repeated probes
  from a runner about an hour later (`targets` input of the workflow) and three
  from Turkey all got X25519MLKEM768 at the same address, 91.209.205.150. The
  one classical answer came from a backend or configuration state that did not
  persist; its cause is unknown.
- **www.tcmb.gov.tr** times out from the Turkish vantage point but answers
  from the US (classical X25519).

From the US the totals were 50 of 80 sites preferring PQ (mean 67.8, grade C).
A single scan is a snapshot: repeat it, and scan from where the users are,
before drawing conclusions about one host.

## Limitations

- **Vantage points and time.** CDNs and load balancers can answer
  differently by region, by edge node and over time (see Halkbank above). The
  sample covers two regions; repeat a scan, from where your users are, before
  drawing conclusions about a single host.
- **Go's ClientHello.** Preference is measured with the key shares Go sends
  by default (X25519MLKEM768 and X25519). A server might choose differently
  for clients that offer other key shares.
- **TLS over TCP only.** HTTPS and mail (direct TLS and STARTTLS for SMTP,
  IMAP and POP3) are probed. QUIC/HTTP/3, other STARTTLS protocols (XMPP,
  LDAP, PostgreSQL), SSH and IPsec are not.
- **Groups Go implements.** Only those PQ groups are tested: the three
  RFC 10024 hybrids and MLKEM1024. Obsolete pre-standard Kyber codepoints are
  not tested.
- **No PQ handshakes on TLS 1.2-only servers.** When a server answers a
  TLS 1.3 offer with TLS 1.2, the PQ-only handshakes are skipped and PQ
  support is recorded as "no". The reason is stated in the result, since the
  hybrid groups are defined only for TLS 1.3.
- **Resets without an alert.** Many servers close the connection instead of
  sending a TLS alert when no offered group is acceptable. qscan counts such a
  close on a PQ-only handshake as "not supported" only if the default TLS 1.3
  handshake, which carries an X25519MLKEM768 key share, succeeded on the same
  path. Otherwise a middlebox dropping large ClientHellos cannot be ruled out,
  and the answer is "unknown".
- **The inventory is pattern-based.** There is no data-flow analysis.
  Algorithms selected at runtime (for example from configuration or through
  `crypto.Signer` interfaces) can be missed, and dead code can be reported.
  Rules cover common APIs, not every library.
- **Dependency versions.** A version is reported only when it is exact: a
  pin in the manifest (go.mod, `==`, an exact npm version, Gradle coordinates,
  pom.xml `<version>` with `${property}` resolved) or a lockfile next to the
  manifest (package-lock.json, Cargo.lock, poetry.lock, uv.lock). Ranges
  without a lockfile, versions inherited from a parent POM or BOM, and
  transitive dependencies are left without a version.
- **Encrypted keys.** For an encrypted PKCS#8 private key, the algorithm
  cannot be known without the password, so it is reported as `unknown`.

## Authorized use only

qscan performs ordinary TLS handshakes: no exploitation, no fuzzing, and no
more connections than a browser would open. By default it runs 5 targets in
parallel, starts at most 2 new targets per second, and uses an 8-second
timeout per handshake. Repeated probing can still be noticed, logged or rate
limited. **Only scan systems you own or are authorized to assess.** Public
websites are scanned here for research purposes only.

## Project layout

```
cmd/qscan/          CLI: tls, scan, diff, repo
internal/pqc/       algorithm and group classification (with sources)
internal/tlsprobe/  per-target handshakes, supports vs prefers logic
internal/tlstest/   local TLS servers for offline tests
internal/scan/      worker pool, rate limit, target list parsing
internal/score/     scoring model (default.yaml) and findings
internal/report/    HTML/JSON/CSV/text reports and baseline diff
internal/inventory/ source rules, manifests, key material, CBOM
```

## Development

```sh
go build ./... && go vet ./... && go test ./...
golangci-lint run
```

The TLS tests start local servers to cover these cases: PQ-only,
classical-only, supports-but-prefers-classical, all hybrid groups, legacy
TLS 1.0–1.2, an ML-DSA certificate, an unreachable port and an untrusted
chain. No test needs network access. Test certificates and keys are
generated at runtime, and none are committed.

## References

- RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- NIST IR 8547: Transition to Post-Quantum Cryptography Standards (final, October 2026)
- RFC 8446 (TLS 1.3), RFC 8996 (deprecating TLS 1.0/1.1), RFC 7518 (JOSE algorithms)
- CycloneDX 1.6 specification, Cryptography Bill of Materials

## License

MIT
