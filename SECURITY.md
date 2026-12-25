# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in strike, please report it
responsibly. **Do not open a public issue.**

Use GitHub's private vulnerability reporting:

1. Go to the [Security tab](https://github.com/istr/strike/security) of this
   repository.
2. Click **Report a vulnerability**.
3. Provide a description, steps to reproduce, and any relevant details.

You will receive an acknowledgement within 72 hours. We aim to provide a fix
or mitigation plan within 14 days of confirmation.

## Supported versions

Security fixes are applied to the latest release on the `main` branch.

## Scope

The following are in scope for security reports:

- Container escape or privilege escalation via strike lanes
- Command injection through lane definitions, image references, or arguments
- Path traversal in tar extraction, source mounting, or output handling
- Secret leakage through process arguments, logs, error messages, or cache
  artifacts
- Digest verification bypass (image pinning, spec hash integrity)
- Supply chain issues in the bootstrap process or dependency chain
- Cryptographic weaknesses in signing or key handling
- SBOM integrity or attestation bypass
- Rekor transparency log response forgery (SET verification bypass)

## Threat model

strike operates in a security-sensitive domain: it executes arbitrary container
images, performs keyless signing, manages secrets, and interacts with OCI
registries. The threat model assumes:

**Trusted:** The lane definition author (the person writing `lane.yaml`) and
the host running strike. The lane definition is code -- it controls what images
run, what network access is granted, and what secrets are injected.

**Untrusted:** Container images (despite digest pinning, images may contain
malicious code), registry responses, and data flowing through step inputs and
outputs. A compromised or malicious step container must not be able to escalate
privileges, access secrets of other steps, modify its own inputs, or survive
past its exit.

**Semi-trusted:** The OCI registry. strike verifies image digests, but a
compromised registry could serve valid-looking but malicious content for
unverified artifact types.

### Attestation soundness: best-effort vs end-to-end

strike attests claims about the build environment by recording observations
made by its non-executing control plane. The control plane sees the build
environment only through the container engine; its observations are therefore
as honest as the engine is. This places a structural ceiling on what strike
can attest:

- **Best effort** -- engine in a separate trust domain (remote engine reached
  over TCP per `CONTAINER_TLS_*`). strike soundly attests the claims it seals
  by its own action: declared lane scalars, the published artifact's digest
  and signature, control-plane-generated SBOM, front-observed peer identity,
  Rekor-anchored timestamps. Other links (build provenance, egress
  completeness, intra-run handoffs, runtime state, which step reached a peer)
  are recorded but marked as engine-dependent, sound only to a verifier who
  trusts the engine. strike has no check of its own on the isolation between
  containers: if it breaks, a connection can be attributed to the wrong step,
  but the observed identity of the peer stays verified
  ([ADR-038](docs/ADR-038-protocol-mediated-ssh.md) D5).
- **End-to-end** -- engine in the same trust domain as the control plane
  (local rootless, or remote with engine TCB attested via TEE). All links
  close; the chain from signed source to deployment outcome is sound.

A malicious step container is tolerated by the threat model: it is the
*subject* of attestation and is contained by the seals strike places around
it. A malicious engine is not tolerated: it is the *substrate* of attestation,
and breaks of complete ingress/egress mediation or honest reporting cannot be
detected by a non-executing control plane. The structural argument and the
proof-strategy sketch are in [the attestation-soundness foundation note](docs/ATTESTATION-SOUNDNESS-AND-THE-TRUST-BOUNDARY.md).

### Wallclock trust

strike trusts the wallclock of the host it runs on. This assumption
affects two concrete security surfaces:

- **Peer certificate validity windows.** When strike dials a declared
  peer over TLS, Go's standard library checks the certificate's
  `NotBefore` and `NotAfter` against the host clock, even in
  leaf-pinned mode. A clock set back before a pinned
  certificate's expiry could cause strike to accept an
  otherwise-correctly-pinned but revoked-then-expired certificate.
- **Ephemeral CA validity windows.** strike issues short-lived
  certificates (per [ADR-015](docs/ADR-015-internal-clock-dispatch.md)
  and the per-lane-run ephemeral CA of
  [ADR-028](docs/ADR-028-step-container-egress-mediation.md)) with
  timestamps from the host clock. A skew large enough that
  container processes see strike's certificates as not-yet-valid
  or already-expired causes denial-of-service rather than
  compromise, but is a real failure mode.

The deploy-attestation timestamps strike writes into predicate
fields are not, by themselves, security-relevant: the trusted
time of an attestation event is the RFC3161 TSA token carried in
the sigstore bundle (Rekor v2 supplies no integrated timestamp; see
[ADR-040](docs/ADR-040-control-plane-sbom-and-keyless-attestation.md)).
Verifiers cross-check predicate timestamps against that trusted
timestamp; a strike-side wallclock error is detectable downstream
and does not forge a cryptographic claim.

strike does not currently implement
[RFC 8915 NTS](https://www.rfc-editor.org/info/rfc8915) directly.
Operators concerned with wallclock manipulation by a network
adversary should configure the host's time daemon to use
NTS-secured sources -- e.g., the PTB `ptbtime1-4.ptb.de` servers,
or equivalent services operated by national metrology institutes.
Direct NTS integration in strike is intentionally deferred: the
attack surface is bounded by lane TTL (1h per the ephemeral-CA
validity window), and the RFC3161 TSA token anchors the trusted
time of attestation events externally to strike. A lane-declared NTS
time source -- mirroring the `resolver` schema with `adn`, `ip`,
and `trust` fields -- remains an option if a concrete operational
need emerges.

### OWASP Top 10 mapping

The highest-risk categories for a CI/CD executor like strike:

**A03 Injection** -- The primary risk. strike communicates with the container
engine via REST API over a Unix socket. There are zero `exec.Command` calls
and zero `os/exec` imports in the entire codebase. State capture and HTTP
probes run inside containers via the Engine API; registry pushes and other
control-plane acts are API calls the controller makes itself. Lane definitions
cannot inject shell metacharacters because there is no shell and no subprocess
spawning.

**A08 Software and Data Integrity Failures** -- strike's core mission.
Unsigned container images must not leave the local store (enforced by the
unsigned-OCI-blocks-network guard). All external images must be digest-pinned.
Every SBOM document is attached as an OCI 1.1 referrer and named by its
digest in the signed provenance statement, and the SBOM of the pushed image
is also a signed statement of its own
([ADR-059](docs/ADR-059-sbom-sealed-digest-and-signed-statement.md) D1 to
D3). The bootstrap proves
reproducibility through three checks: a second build in the same run with the
cache bypassed, whose image must be byte-identical to the first; a digest
equality between the bootstrap and the released strike rebuilding the same
commit on another host; and a rebuild of the binary without strike, from the
pinned Go image. None of the three defends against a compromised compiler
([ADR-009](docs/ADR-009-bootstrap-reproducibility-proof.md)).

**A02 Cryptographic Failures** -- Signing uses ECDSA P-256 via Go's
`crypto/ecdsa` with `crypto/rand`. No use of `math/rand` for security-relevant
operations. Every TLS connection admits only the suites and groups listed in
the contract, and each handshake is checked against them. A lane can narrow
them further with its field `algorithm`, and nothing widens them
([ADR-062](docs/ADR-062-ssh-and-tls-algorithm-policy.md)).

**A01 Broken Access Control** -- Step containers run with `--cap-drop=ALL`,
`--read-only`, and `--security-opt=no-new-privileges`. Networking is a
per-step `pasta` capsule whose egress passes through strike's TLS mediator
or, for an SSH peer, its SSH front; a step with no declared peers gets an
empty allowlist and no connection succeeds. Output directories are mounted
with `noexec,nosuid`. Inputs are read-only.

**A05 Security Misconfiguration** -- The hardened security profile is
expressed as `container.RunOpts` fields in `internal/executor/podman.go`
and is not configurable by lane definitions. Steps control only the image,
arguments, environment, declared peer list, and declared inputs and outputs.

**A06 Vulnerable and Outdated Components** -- `govulncheck` runs in CI and
reports only actually-reachable vulnerable functions. Dependencies are minimal
(~28 transitive).

## Design principles

strike is designed with a minimal attack surface:

- **No subprocess execution** -- zero `exec.Command` calls, zero `os/exec` imports. All operations use the container Engine REST API over Unix socket.
- **No root** -- runs entirely under rootless podman.
- **No network by default** -- every step runs under a capsule whose
  egress passes through strike's TLS mediator ([ADR-028](docs/ADR-028-step-container-egress-mediation.md),
  [ADR-033](docs/ADR-033-ssh-peer-egress-and-unified-mediation.md)) or, for an
  SSH peer, its SSH front ([ADR-038](docs/ADR-038-protocol-mediated-ssh.md)).
  A step that declares no peer gets an empty allowlist, and the mediator
  refuses every SNI on that connection. A step with a declared peer list is
  admitted only against the trust anchor each entry carries; see
  [ADR-022](docs/ADR-022-network-opt-in-as-peer-list.md). Trust anchors
  are recorded in the deploy attestation for audit. Enforcement is
  mediated for both peer protocols, not a kernel-level network on/off
  switch. The mediator admits an HTTPS peer per connection against the
  declared certificate anchor. The SSH front ends the SSH connection of
  the container and admits git commands alone; strike opens its own
  connection to the peer, checks it against the declared host keys and
  authenticates with the host's ssh-agent, so no key and no agent socket
  reaches the container (ADR-038 D3, D5). A verifier reading the
  attestation sees what the lane author declared and what strike
  actually admitted.
- **Digest pinning** -- all external images must be referenced by SHA-256
  manifest digest.
- **Secrets via API request body** -- passed as JSON over Unix socket in the
  container create request, never via process arguments or strike's own
  environment.
- **Read-only root filesystem** -- step containers cannot modify their image.
- **No capabilities** -- `--cap-drop=ALL` removes all Linux capabilities.
- **No privilege escalation** -- `--security-opt=no-new-privileges` prevents
  setuid and setgid.
- **Output validation** -- declared outputs are validated against expected
  content types and size bounds.
- **Mandatory TLS for TCP connections** -- when connecting to a remote
  container engine over TCP, strike requires server-side TLS (TLS 1.3
  minimum). Unencrypted TCP is rejected at startup. When a pinned CA is
  set via `CONTAINER_TLS_CA`, only that CA is trusted. Otherwise the
  system CA store is used. Mutual TLS is supported when client cert and
  key are provided via `CONTAINER_TLS_CERT` and `CONTAINER_TLS_KEY`.
- **Transparency logging** -- deploy attestations (keyless DSSE envelopes)
  are submitted to a Rekor v2 transparency log as `dsse` entries and
  verified against the log's inclusion proof before acceptance -- a forged
  Rekor response is a hard error, not a transient failure.
- **Audit logging** -- when `STRIKE_AUDIT=1` is set, every API request
  to the container engine is logged with method, path, response status,
  and duration. Request bodies are never logged (they may contain secrets).

## Container security profile

All step containers run with these settings (expressed as
`container.RunOpts` fields in `internal/executor/podman.go`):

```
podman run \
  --cap-drop=ALL \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --rm \
  --security-opt=no-new-privileges \
  --network=pasta:<per-step capsule args, empty allowlist by default> \
  --dns=<the capsule's own resolver address> \
  -v /host/out:/out:rw,noexec,nosuid \
  -v /host/input:/input:ro \
  image@sha256:... \
  arg1 arg2
```

What a step container **cannot** do: start nested containers, modify its own
image, execute from /out or /tmp, create setuid binaries, reach a peer it did
not declare, write anywhere except /out and /tmp, survive past its own exit,
or escalate privileges.

A step container's environment is exactly the step's declared `env` plus its
resolved secrets; the executor injects no variables of its own.

Steps have a configurable timeout (default: 10 minutes). When a step
exceeds its timeout, the context is cancelled and the container is
forcibly removed. Set per-step via `timeout: "30s"` in the lane
definition.

## User namespace mapping

All container steps run with `--userns=keep-id`. This maps the host user's UID
to the same UID inside the container and every other container UID into the
subuid range, so files written under that UID belong to the calling user
across the boundary between strike and the engine
([ADR-003](docs/ADR-003-rootless-end-to-end.md)); the hardened profile above
relies on that mapping
([ADR-005](docs/ADR-005-hardened-container-profile-non-configurable.md)). The
mapping does not choose the process user: a step whose image declares a `USER`
runs as that user (a `nonroot` image runs as 65532, a subuid on the host
side), and only a step whose image declares none runs as the host user's UID.
No step and no part of the bootstrap runs a container engine of its own:
strike is a client of exactly one engine, the operator's.

This does **not** grant additional capabilities. Seccomp and AppArmor profiles
remain active. An attacker who escapes a step container reaches at most the
host user's own UID -- the UID a step runs as when its image declares no
`USER` -- and otherwise an unprivileged UID from the subuid range; rootless
podman grants nothing beyond what the host user already holds.

## Secret handling

Secrets flow through the system as follows:

1. Lane definitions reference secrets by name with a source URI
   (`env://VAR_NAME` or `file:///path`).
2. At execution time, strike resolves the source and holds the value in process
   memory only.
3. Secrets are passed to step containers as environment variables via the
   container engine REST API request body (JSON over Unix socket). Secrets
   are never written into strike's own process environment and never
   appear in process arguments; the only values strike reads from its
   environment are declared, short-lived, audience-bound per-run tokens
   (ADR-058 D7).
4. Secrets are never written to disk, never included in cache artifacts, and
   never logged.

Secrets are wrapped in a `SecretString` type that overrides `String()`,
`GoString()`, `Format()`, `MarshalText()`, and `MarshalJSON()` to return
`[REDACTED]`. This provides type-level leakage prevention -- accidental
logging, fmt.Printf, or JSON serialization of a secret value always
produces `[REDACTED]` instead of the plaintext.

## Known limitations

- **Engine-socket holders can read the per-run tokens.** The builder and
  registry tokens reach strike through the engine invocation, and no channel
  hides a value from a holder of the engine socket (inspect, `showsecret`,
  exec); the bound is the fifteen-minute token lifetime strike enforces and
  `--rm` ([ADR-058](docs/ADR-058-registry-client-identity-workload-token.md)
  D4).
- **A token realm on another host is unsupported.** strike presents the
  registry token to the declared `host:port` only and dials no token realm,
  so a registry that needs a token exchange at a realm on another host
  cannot be a deploy target (ADR-058 D5).
- **A credential cluster is linked but never invoked.** go-containerregistry's
  `authn` package, which the registry client needs, links
  `github.com/docker/cli` and `github.com/docker/docker-credential-helpers`;
  strike consults no keychain, so no `docker-credential-*` helper can run.
  `go list -deps ./cmd/strike` shows the linked packages (ADR-058 D6).
- **The secret zero is delivered.** Each per-run token is a credential the
  invocation delivers; no attested workload identity replaces it yet
  (ADR-058 D7).
- **Deploy steps reject SSH peers.** The transport deploy family (rsync,
  scp, sftp, and git over SSH) is named but not built. The SSH front of
  ADR-038 D1 serves the git commands of container steps alone, so strike
  refuses an SSH peer of a deploy capture when it validates the lane
  ([ADR-051](docs/ADR-051-deploy-as-sealing-point.md) D5).
- **DNS-over-TLS resolution and TLS mediation run per step.** Each
  network-enabled step gets its own resolver and mediator listeners in
  its capsule context; they are not centralized on the run-level front
  of [ADR-038](docs/ADR-038-protocol-mediated-ssh.md) D2.
- **`strike verify` does not read the SBOM yet.** A registry deploy signs
  the digest of every SBOM document into the provenance statement and
  publishes the SBOM statement, but the verdict of `strike verify` covers
  neither: it checks no document against the digest the sealed statement
  names, and it skips the bundle of the SBOM statement (ADR-059 D4).

## Security toolchain

The following tools run in CI on every change:

- **golangci-lint** with gosec enabled -- pattern-based and SSA-based security
  scanning (command injection, hardcoded credentials, insecure TLS, weak
  crypto, decompression bombs, path traversal).
- **govulncheck** -- official Go security team tool, reports only
  actually-reachable vulnerable functions in dependencies.
- **go test -race** -- detects data races in concurrent code.
