# Security-critical core, verification candidates and encapsulation

Assessment of strike at `af95dfec07c5a752ec7338fff9e732b320141df6` (2026-12-07).
Written 2026-12-11 by the analysis lane.

Status: analysis report. It is not a repository document -- it names roadmap
items, which repository docs must not. It contains no executor instruction and
creates no roadmap item. Every recommendation is an option for the operator to
ratify, not a decision.

## 0. Scope, method, limits

**Read in full at the anchor.** ARCHITECTURE.md, SECURITY.md, AI-WORKFLOW.md,
docs/ATTESTATION-SOUNDNESS-AND-THE-TRUST-BOUNDARY.md,
docs/BETA-DEFINITION-OF-DONE.md, roadmap/_order.md and every open item title;
the CUE contracts of the lane, endpoint, attest, provenance, record, output,
primitive and trustlayers packages; the hand-written production Go of
internal/verify, wire, deploy, registry, transport, mediator, capsule, front,
egress, resolver, lane, executor, container, primitive, endpoint, schema,
config and cmd/strike.

**Not read.** internal/clock, closer, copier, probe; output/handle.go;
provenance/record.go; the union decoders in internal/endpoint;
container/version.go; schema/validation_error.go; deploy/catalog.go past line
140; test code except where cited; AGENTS.md (no executor instruction is
authored here).

**Limits.**

- Generated Go types are gitignored and absent from the tree. Statements about
  them rest on the CUE definitions and on use sites.
- Per AI-WORKFLOW.md the analysis lane grounds by reading and acquires no
  toolchain. No Go code was built or run. A Go 1.24 binary exists in the
  analysis sandbox and was deliberately not used.
- Where a finding is about run-time behavior it is a prediction from reading,
  supported by a line-for-line port or a small model run outside the
  repository (Python, scratch only). It becomes a measurement only through a
  dictated executor-side test.

**Evidence tags.** [R] read at the anchor, with file and line. [G] whole-tree
search at the anchor. [P] prediction, to be gated by a test. [W] primary
source on the web, see section 9. [J] judgment.

**Size of the object.** 18,431 lines of hand-written product Go (internal, cmd,
contract; without testutil, regtest and generated code), 2,251 lines of CUE
contracts, 157 test files with 676 Test functions, 0 Fuzz functions. [G]

## 1. Bottom line

1. The code that matters most is small and nameable: the offline verifier
   (internal/verify 1,171 lines, internal/wire 80 lines) and the verdict logic
   (cmd/strike/verify.go, 457 lines). A defect there is a false PASS that
   nobody downstream can detect. Next comes what gets signed (the sealing path
   in internal/deploy), then the confinement of step code (container profile,
   egress, credentials), then input integrity (lane validation, cache key,
   scheduler).
2. "Most security-relevant" and "best candidate for formal verification" are
   not the same set. The value of verifying a unit is impact times how
   precisely its property can be stated times how small and stable it is.
   About half of the findings below are omissions -- a check that does not
   exist, a documented claim without code. Verifying existing code does not
   find those. A written property list does.
3. Today's package structure works against verification. internal/verify
   transitively imports 22 internal packages with 12,413 lines, 67% of the
   product code, because of four symbols, and the verdict lives in package
   main. The core has to become a leaf before any method pays off.
4. The methods that fit best are the plain ones: decision tables in CUE
   checked exhaustively, differential testing against independent
   implementations, fuzz targets (none exist today), model checking for the
   one concurrent algorithm, and type-level enforcement. Deductive
   verification of Go source is still a research prototype and does not
   belong on the beta path. If "formally verified" is meant literally, the
   realistic place is the pure core of the future Rust verifier, cross-checked
   against the Go core.
5. This pass found two implementation defects in exactly the classes of code
   that formal methods are good at -- a Merkle proof routine in the verifier
   that does not terminate on an over-long proof (F1) and a double-fire race
   in the scheduler (F2) -- plus seven specification and documentation gaps
   (F3 to F9). F1 and F2 are predictions and need a test each.

## 2. Which code influences security most

Ranking criterion: what one defect causes, whether anyone downstream can
notice, and who can trigger it.

| Rank | Unit | Where | A defect means | Who can trigger it |
|---|---|---|---|---|
| A1 | Bundle verification | internal/verify without resolve.go; internal/wire | false PASS, or no verdict at all | anyone who can serve or attach a bundle |
| A2 | Verdict and policy | cmd/strike/verify.go; verify/resolve.go; registry/referrer.go | false PASS through gating, presence or subject logic | same |
| B1 | Sealing path | internal/deploy: project, canonical, keyless*, sign, push, digest_state | a valid signature over a false statement | engine, registry, step output |
| B2 | Trust-layer table | contract/trustlayers, provenance, attest | engine-reported data presented as sealed | schema change |
| C1 | Container profile | internal/container; executor/podman.go | step code leaves its sandbox | lane author, step code |
| C2 | Egress mediation | capsule, mediator, resolver, front, egress, transport | undeclared reach, or a wrong peer accepted | step code, network |
| C3 | Credentials | lane/secret.go; registry/credential.go, reads.go; deploy/push.go; capsule/sshforward.go | a token or agent identity usable outside its declared scope | step code, registry |
| D1 | Lane ingestion and policy | internal/lane (parse, validate, dag); contract/lane | a lane that violates a principle is accepted | lane author |
| D2 | Artifact plumbing | internal/registry (archivewrap, seedtar, materialize, imageextract); lane/symlink.go; executor/pack.go | content differs from its digest; path escape | step output, registry |
| D3 | Cache key and lookup | registry/cache.go; cmd/strike/run.go | a stale or foreign output is reused silently | lane change, local engine store |
| D4 | Scheduler | internal/lane/runtime.go | a step runs twice, or before its inputs exist | timing |
| D5 | SBOM cataloger | deploy/catalog.go, flatten.go | crash or resource exhaustion in the process that holds the credentials | image content |

Why tier A is on top: every other tier has a second line of defense. A wrong
statement can still be caught by a correct verifier and a careful policy. A
wrong verifier is caught by nothing. Tier A is also the only code a relying
party runs who was not present at build time.

Why tier B is second and not first: the trust-layer theory already limits what
a producer defect can claim. The layer of a field is derived from its
provenance kind by one table, and the table is machine-checked. This is the
strongest existing building block in the tree. [R]

Strengths worth keeping (all [R]): fail-closed layering in `Verifier.Verify`
with a single success return; differential tests against sigstore-go; an
opaque `VerifiedConn`; a credential transport that refuses redirects and
foreign hosts; registry reads confined to declared registries through
anchor-verified dials; a resolver that contacts no upstream, which closes DNS
exfiltration structurally; a post-create read-back of the container profile;
no os/exec anywhere.

## 3. Findings of this pass

### F1 -- Merkle proof routine does not terminate on an over-long proof

- Code: `rfc6962RootFromProof`, internal/verify/rekor.go:186-209. [R] The loop
  is the inclusion-proof verification of RFC 9162 section 2.1.3.2 without two
  of its guards: failing when `sn` is already 0 while path elements remain,
  and bounding the inner right-shift by "or fn is 0". [W]
- Effect: with `fn == sn == 0` and one more path element, the inner loop
  `for fn%2 == 0 { fn >>= 1; sn >>= 1 }` never ends. Smallest case: index 0,
  size 1, one hash. [P]
- Reach: `Inclusion` recomputes the root (rekor.go:68) before it checks the
  checkpoint signature. `inclusionProof.hashes` is covered by no signature
  checked earlier. Appending one hash to any honest bundle is enough. Callers:
  `strike verify` (cmd/strike/verify.go:397) and the producer when it verifies
  base-image SBOM bundles during a deploy (internal/deploy/base_sbom.go:68).
  [R][G]
- Who: a registry, mirror or storage backend; anyone with push rights to the
  repository, since referrers are attachable; for the producer path the
  registry of the base image.
- Class: availability, not soundness. No false PASS. A registry can deny
  anyway ("denial, not deception"), but a spinning process is not a verdict,
  the doc comment of `Verify` promises a total order (verify.go:114-119), a
  non-registry party can trigger it, and a foreign registry can stall a
  deploy.
- Evidence: line-for-line Python port. All 2,080 honest proofs for tree sizes
  up to 64 verify. With one hash appended, 2,080 of 2,080 never leave the
  inner loop. [P]
- Tests at the anchor: one two-leaf test with a correct and a missing path
  (rekor_internal_test.go), one flipped hash (differential_test.go:218). No
  over-long path. [G]
- Options: add the two RFC guards; or reject a path whose length is not the
  one that index and size determine; or delegate to
  `golang.org/x/mod/sumdb/tlog.CheckRecord` -- x/mod is already a direct
  dependency and rekor.go already imports its `note` package [G][W]; or keep
  the routine and use tlog as a differential oracle in tests.

### F2 -- Scheduler can fire a node twice

- Code: `Runtime.Run`, internal/lane/runtime.go:86-99. The seeding loop tests
  the live counter `n.pending.Load() == 0`, while `fire` (runtime.go:108-134)
  decrements successors and starts them at zero. There is no fired flag. [R]
- Effect: a non-root whose predecessors complete while the seeding loop is
  still iterating is started by its predecessor and again by the seeding
  loop. Then the step runs twice (a deploy included), `remaining` reaches zero
  one fire early so `Run` returns while a fire is still running, and a
  successor with a second predecessor receives two decrements from the same
  node and can start before the other predecessor has published. [P]
- Evidence: explicit-state model over all interleavings and visiting orders
  (Python; run, publish and decrement modelled as one atomic step, which is
  coarser than the code). A double fire is reachable in 1 of 2 visiting
  orders for a two-node chain, 4 of 6 for a three-node chain, 18 of 24 for a
  diamond, 2 of 6 for two roots into one sink. With a static seed criterion
  (`len(n.preds) == 0`) it is unreachable in all four. [P]
- Likelihood: low in production. A root's whole step must finish while the
  seeding loop still iterates, which needs an immediate failure or a
  descheduled seeding goroutine. Stub `run` functions in tests widen the
  window. Not measured.
- Option: seed from the static in-degree. One line; the gate is a
  deterministic concurrency test (section 6, M6).

### F3 -- Spec hash is ambiguous and incomplete

- Code: `SpecHash`, internal/registry/cache.go:18-52. It writes the image
  digest, each argument, `k=v` environment pairs and `name=hash` input pairs
  into one SHA-256 with no separators and no lengths. [R]
- Effect: distinct step specs hash alike. `["--out","dir"]` equals
  `["--outdir"]`; argument `FOO=bar` equals environment `FOO=bar`;
  environment `A="1B=2"` equals `A=1, B=2`. My re-derivation reproduces all
  four vectors in test/crossval/spechash and then produces these collisions.
  [P]
- Not in the key at all: outputs, secrets, workdir, peers, provenance. [R]
  For pack steps the gap is known and parked (item-0124). The missing framing
  is not mentioned in any open roadmap item. [G]
- Lookup: a hit is a mutable local tag
  `localhost/strike/{lane}/{step}:{hash}` in the engine store, with no anchor
  in the control plane (cmd/strike/run.go:286-329). A step that a deploy reads
  is never cached (`sealsArtifact`); steps further upstream are. [R]
- Documentation: README.md:297 says lookup is "local-first, then remote". No
  remote lookup exists in the code. [G] SECURITY.md does not list cache
  soundness as a limitation. [G]
- Class: integrity of reuse. A changed step can silently reuse the output of
  its previous definition, and the attestation then describes a build whose
  intermediate input did not come from the declared spec.

### F4 -- SSH command allowlist is a prefix test

- Code: `allowedSSHCommand`, internal/front/front.go:248-251, accepts any
  string that starts with `git-upload-pack ` or `git-receive-pack `. The whole
  string goes to `session.Start(cmd)` upstream (capsule.go:553), as user
  `git`, authenticated with every key the operator's ssh-agent offers
  (capsule.go:505-506). [R]
- Effect: OpenSSH runs a requested command under the user's login shell. [W]
  On a host where `git` has an ordinary shell, `git-upload-pack 'x'; <cmd>`
  runs `<cmd>`. Forges and `git-shell` restrict this on the server side
  [W]; a self-hosted bare repository on a plain host does not. The attacker
  is step code that was given an SSH peer. [P]
- ADR-038 states that anything outside the allowlist, an arbitrary command
  included, is refused (docs/ADR-038, lines 83-89). The prefix test does not
  deliver that. [R] No test uses a command with trailing shell syntax. [G]
- Related, by design today: every SSH peer may push as well as fetch, and
  agent key filtering is parked (item-0178).

### F5 -- Capture mounts are unvalidated host bind mounts

- Contract: `#CaptureMount.source: string & !=""` with the comment "not a host
  path" (contract/lane/lane.cue:451-459). [R]
- Code: deploy.go:687-694 copies `source` into `container.Mount`, and
  `buildMounts` emits it as type `bind` (internal/container/podman.go:
  1190-1206). Nothing validates `source`. [R][G]
- Effect: this is the only lane-reachable host bind. [G] A lane can name the
  engine socket as source; a read-only bind does not stop a connect, and
  keep-id maps the container user onto the socket's owner. [P] ADR-055 M7
  says production binds no host path. [R]
- No lane, fixture or doc in the tree uses `mounts:`. [G] The feature is
  unexercised end to end, which makes removal an honest option under "code is
  liability".
- Related: `DefaultSecureOpts()` returns a plain struct whose security fields
  any caller can change (engine.go:204-213), and the profile read-back checks
  read-only root, no-new-privileges, capabilities, the keep-id mapping, hosts,
  resolver and environment, but not mounts, network mode or seccomp
  (podman.go:505 onward). [R]

### F6 -- Documented claims without code

The beta bar is that every documented promise is green behind a gate or
declared as a limitation. These five are neither.

| Claim | Where | Code at the anchor |
|---|---|---|
| Attestations go to Rekor as `dsse` entries and are verified against the inclusion proof before acceptance | SECURITY.md:210-213 | Submitted as `hashedrekord` (deploy/keyless_clients.go:228-237). The producer verifies none of its own receipts: `.Verify(` has three product call sites, none on that path. [G] ADR-013's amendment records the v2 verification set as undecided (lines 155-172). [R] |
| Unsigned images cannot leave the local store ("unsigned-OCI-blocks-network guard") | SECURITY.md:139-140 | No such guard. [G] `Deployer.Execute` pushes before it signs. [R] |
| `SecretString` overrides `Format()` | SECURITY.md:290, ADR-006:28 | No `Format` method (lane/secret.go has String, GoString, MarshalText, MarshalJSON). [R] fmt does not call String on unexported fields, and non-string verbs bypass it. [W] `SecretString` sits in unexported fields at registry/credential.go:34, registry/reads.go:66, deploy/push.go:394. [G] No evidence that such a struct is formatted today. |
| Go checks NotBefore and NotAfter "even in leaf-pinned mode" | SECURITY.md:88-93 | Leaf mode sets `InsecureSkipVerify` and compares bytes only (transport/dial.go:131-135, 206-233). [R] With that flag crypto/tls accepts any certificate. [W] lane/validate.go says so itself: in leaf mode the comparison "asks nothing of the content". [R] |
| Outputs are validated against size bounds | SECURITY.md:202-203 | No bound on outputs. [G] |

Also stale: SECURITY.md:35 lists "SET verification bypass" in scope, a Rekor v1
concept that ADR-013 retired. [R]

### F7 -- Signed statements are not schema-validated at run time

- `schema.ValidateDef` has seven test callers and no product caller. Product
  code validates `#Attestation`, `#Bundle` and the provenance record only.
  [G]
- `strike verify` decodes the sealed statement into the Go type without
  `DisallowUnknownFields` and checks predicateType and laneDigest. For the
  other two layers it checks predicateType only (cmd/strike/verify.go, from
  line 273). [R][G]
- Not checked: the statement's OIDC block against the certificate, and any
  binding between the statements of one deploy. No shared identifier exists
  (`invocationId` is optional and reproducible by design,
  contract/attest/predicate.cue:165-172). Impact is low today because all
  statements must name the same subject digest; it matters once item-0168
  adds a statement that names other bundles. The attest wire freeze is in
  effect, so a fix through the wire needs ratification.

### F8 -- Lane validation walks a hand-maintained list of sites

- `validateTrustAnchors` (lane/validate.go:806 onward) lists resolver, OIDC,
  three keyless endpoints, step peers, registry targets, registries and
  storages. Deploy capture peers are missing, although the comment says every
  declaration site is walked. `validatePeerAnchors` omits them too. [R]
- `OIDC.Trust` is required and validated, and used nowhere else
  (validate.go:812 is the only reference). [G]
- `#InputRef.digest?` (contract/lane/lane.cue:262) reads like an integrity pin
  and is read by no Go code. [G]
- Capture ids have no uniqueness rule in CUE or Go. [G]

### F9 -- Symlink containment is defeated by composing links

- `SymlinkEscapes` (lane/symlink.go:21-27) decides per link, lexically. [R]
- `d/up -> ..` and `esc -> d/up/..` are both judged contained, yet `tree/esc`
  resolves to the parent of the tree. Checked against a real filesystem. [P]
- Impact is limited where resolution happens inside a consumer container. It
  is not limited for pack layers, whose root is the container root; that is
  the subject of item-0126, which this strengthens: containment decidable
  "from the element alone" needs link chains resolved within the element, or
  links through other links rejected.

### Smaller observations

All [R] unless noted.

- Mediator admission is by SNI only; Host and :authority are not compared, so
  a shared-hosting peer allows domain fronting. No doc mentions it.
- `EphemeralCA.GetCertificate` caches by the raw SNI string (transport/ca.go:
  152-212); case and trailing-dot variants each mint a certificate.
- The cataloger runs `debug/buildinfo` over executables from untrusted images
  (deploy/catalog.go:269, 276) inside the process that holds the builder
  token. The underlying `debug/elf` documents itself as not hardened against
  adversarial input and outside the Go security policy. [W] No `recover()`
  exists in product code. [G]
- `stringExtension` ignores the rest returned by `asn1.Unmarshal`
  (verify/certificate.go:156). `matchesIdentity` compares the re-serialized
  `u.String()` (certificate.go:134-146). The timestamp imprint uses whatever
  hash the token names (verify/timestamp.go:46).
- The lane parser uses `gopkg.in/yaml.v3` (lane/parse.go:13), archived
  upstream and labelled unmaintained [W]; the maintained fork
  `go.yaml.in/yaml/v3` is already in go.mod as an indirect dependency. [G]
- Primitives are transparent named strings. Nine product sites convert with
  `primitive.Digest(x)` and bypass `ParseDigest`. [G]
- `ssh.Dial` at capsule.go:509 takes no context and no timeout.
- A rootful engine produces a warning, not a refusal (cmd/strike/main.go:
  107-108).
- test/crossval covers five producer boundaries (AssembleImage, SpecHash,
  ValidateAttestation, StateDigest, RenderKnownHosts). It has none for bundle
  verification or the verdict -- the part a second implementation is for.

## 4. Candidates for trusted, verified building blocks

Working definition used here (the operator's intent was not stated, see
section 8): a small unit with a written contract whose correctness rests on
something stronger than example tests, so the rest of the system can rely on
it without re-reading it.

| # | Block | Property to establish | Fit |
|---|---|---|---|
| V1 | Bundle verification core | total and terminating on every input; a payload is returned only if every layer passed; agrees with a reference implementation; Merkle arithmetic exact | highest |
| V2 | Verdict function | a pure function from per-layer results and flags to a verdict that equals a ratified table | highest |
| V3 | Canonical encoders | injective, deterministic, idempotent, identical across implementations (canonical JSON, PAE, StateDigest, SpecHash) | high |
| V4 | Trust-layer projection | a sealed field depends on sealed and observed inputs only | high, mostly there |
| V5 | Lane policy checks | each rule holds for every value of a type, not for a list of sites | high |
| V6 | Credential transport | a token is sent only to its declared host over a verified connection, never after a redirect | medium |
| V7 | Trust-anchored dial | every returned connection was checked against exactly the declared anchor | medium |
| V8 | Container spec builder | every step container carries the hardened profile by construction | medium |
| V9 | Scheduler | each node fires exactly once, after all predecessors published; Run returns after the last fire | medium, tiny |
| V10 | SSH command grammar | the upstream command is re-serialized from a parsed form of exactly two shapes | medium, tiny |
| V11 | Symlink containment | lexical decision equals POSIX resolution within the element | medium, tiny |

Properties of V1, stated so they can be checked:

- P1 totality: for every byte string and every trusted root, `Verify` returns
  in time bounded by the input length, with a payload or an error, never a
  panic.
- P2 fail-closed: a returned payload implies that all six layers passed.
- P3 agreement: whatever strike accepts, the reference accepts under the
  equivalent policy. Stricter is allowed; every disagreement is triaged.
- P4 Merkle: for all sizes up to a bound and all indexes, exactly the RFC
  audit path is accepted.
- P5 binding: signature, timestamp and log entry all cover the bytes that are
  returned.

Poor candidates for formal verification, and what to do instead:

- The engine REST client (internal/container). Its behavior is defined by
  podman, not by a specification. Keep it honest with the read-back and with
  integration tests, and make the read-back complete.
- Registry plumbing on go-containerregistry, protobuf and X.509 parsing. This
  is third-party code and forms the residual trusted base. Name it, pin it,
  fuzz the boundary.
- Cryptographic primitives. They are the standard library's. Do not
  re-verify them.
- The SBOM cataloger. Isolate it rather than verify it.
- CLI glue.

## 5. Encapsulation: today and better

### E1 -- Make the verify core a leaf

Today. internal/verify has 1,171 lines and an internal import closure of 22
packages with 12,413 lines (67% of product code), plus cuelang.org/go,
go-containerregistry, yaml.v3, x/crypto and x/net. The cause is four symbols:
`lane.FulcioExtensions` (certificate.go, verify.go) and `lane.Keyless`,
`registry.FetchTrustRoot`, `registry.Transports` (all in resolve.go). The
verdict is in package main. [G]

Better. Three units:

1. a core that maps bundle bytes, trusted-root bytes and a policy of primitive
   values to a payload or a layered error, importing wire, primitive,
   endpoint and clock only -- about 2,100 lines;
2. a pure verdict package without I/O (V2);
3. resolve.go and the referrer fetch outside the core.

Then pin the closure with a go-arch-lint rule; `.go-arch-lint.yml` exists and
already names verify. A leaf core can be fuzzed, driven by the Sigstore
conformance suite, compiled as its own module, and mirrored in Rust.

Fork for the operator: `lane.FulcioExtensions` either moves to a lower CUE
package, which is a schema change, or the core takes a local struct and the
caller converts.

Timing: item-0168 will add the graded verdict on top of cmd/strike/verify.go.
Doing E1 and V2 first is cheaper than doing them afterwards.

### E2 -- Separate the seal core from I/O

Today. `Deployer` has about 20 fields and deploy.go 842 lines; projection,
canonicalization, signing, pushing and engine calls share one type. The
closure of internal/deploy is 86% of the product code. [G]

Better. A pure function from collected records, lane and artifact digests to
statement bytes, and around it a shell that does the I/O. Reproducibility then
becomes a property of one function, and the Rust twin needs only that
function.

### E3 -- Types that carry the proof

- `SecretString`: implement `fmt.Formatter` so every verb redacts, plus
  `slog.LogValuer`. That makes SECURITY.md:290 true.
- Digests: only a parser should be able to construct one. Today the generated
  type is a string and a conversion compiles. This collides with "Go types
  are generated from CUE" and needs a decision (section 8).
- Container spec: split `RunOpts` into a workload part (image, command,
  environment, typed mounts) and a profile part that code outside
  internal/container cannot set. Type mount sources as image or volume
  instead of a free string (F5).
- Separate types for the builder token and for registry tokens, so one cannot
  be passed where the other is expected.

### E4 -- Provenance as a type, not only as a table

The layer table is checked in CUE and by a test. A wrapper type per provenance
kind would let the compiler reject assigning an engine-reported value to a
sealed field. This is the non-interference property of V4 at compile time.
Whether generics over generated types are worth the weight is a judgment
call. [J]

### E5 -- One encoder

Canonical JSON, PAE, StateDigest and SpecHash each frame bytes on their own.
Put them in one package with one framing rule and a domain-separation tag per
use. For the cache key, hash the canonical JSON of a declared CUE struct. Then
"what is in the key" is a contract with cross-validation vectors, and the
pack-step gap of item-0124 becomes a schema question instead of a code hunt.

### E6 -- One place that opens sockets

Today seven product sites construct an outbound path. [G] Three dial through
`DialPeer` of internal/transport and reject every other address:
deploy/push.go:499, deploy/keyless_clients.go:76, registry/reads.go:144. Four
do not: `ssh.Dial` (capsule.go:509, host key pinned), the anonymous system-CA
read path (registry/reads.go:44-52), the token-carrying read path of
`strike verify` (registry/credential.go:88, which also takes a proxy from the
environment), and the TCP engine client (internal/container/transport.go).
Each of the four has a reason, and item-0168 removes the third. But no single
rule says which code may open a socket. One constructor in internal/transport
plus a lint that forbids the rest makes "no ambient network authority"
checkable by search. Item-0144 already aims at the three conforming sites.

### E7 -- A boundary for untrusted bytes

Parsers of bytes that strike does not control (bundles, registry responses,
tar streams, ELF files, engine responses, DNS messages, lanes) are spread
over at least six packages. Give each a size bound, panic containment and a fuzz
target (item-0194 is proposed). For the cataloger consider real isolation.
ADR-040 places it in the control plane on purpose, so the sealed provenance
kind must survive; an in-process sandbox is one way (wazero is already an
indirect dependency [G]). This is a design fork, not a recommendation.

## 6. Methods and where they fit

| Method | V1 | V2 | V3 | V4 | V5 | V6-V8 | V9 | V10-V11 |
|---|---|---|---|---|---|---|---|---|
| M1 decision table in CUE, exhaustive check | | x | | x | x | | | |
| M2 exhaustive small-scope test | x | x | | | | | x | x |
| M3 differential against an independent implementation | x | | x | | x | | | x |
| M4 native fuzzing | x | | x | | x | | | x |
| M5 property-based testing | | | x | | x | x | | x |
| M6 model checking, deterministic concurrency tests | | | | | | x | x | |
| M7 symbolic protocol analysis | design | | | design | | | | |
| M8 deductive verification of Go | (x) | | (x) | | | | | |
| M9 verified twin in Rust | x | x | x | | | | | |
| M10 types and lints | | | | x | | x | | |

**M1 -- decision tables in CUE.** This is the project's own principle applied
to logic: the table is the specification, Go is the second implementation, a
test enumerates every row. For the verdict, three layers with six outcomes
each (none, valid, invalid, and the three pairs) and one flag give 432 cases;
with the fourth gate class and the second flag of item-0168, 5,184. For a
finite function, enumeration is a proof. Cheapest high-assurance step
available. [J]

**M2 -- exhaustive small-scope tests.** For the Merkle routine: all indexes
and sizes up to a bound, the honest path, and every single mutation (drop,
append, flip, swap). My port ran 2,080 cases in well under a second; the same
enumeration would have exposed F1. For the scheduler: all interleavings of
small graphs.

**M3 -- differential testing.** Already practiced against sigstore-go in
internal/verify/differential_test.go. Three more oracles exist:
`x/mod/sumdb/tlog.CheckRecord` for inclusion proofs, compatible with RFC 6962
[W]; the Sigstore conformance suite, which drives any client through a small
CLI protocol and whose bundle-verification cases are data [W] -- how many
cases apply to a verifier that requires Rekor v2, a TSA and DSSE statements
must be measured; and the future Rust verifier named in
test/crossval/README.md. Precedent for the pattern: Cedar pairs an executable
model with differential random testing; its authors report 4 defects found
by proof and 21 by differential and property-based testing. [W]

**M4 -- native fuzzing.** In the standard toolchain since Go 1.18; seed
entries and saved failures under testdata/fuzz run as ordinary tests. [W] It
fits the workflow's gate model without a new tool. The tree has no fuzz
target. Assert no panic and the documented error contract; a hang needs its
own treatment, because the workflow forbids wall-clock bounds in tests.

**M5 -- property-based testing.** For encoders (injectivity, round trip), for
symlink containment against a real filesystem as oracle, for lane validation
(generate lanes, compare CUE and Go verdicts), for the credential transport.
The standard library's testing/quick is weak on generators; a library such as
rapid is a new dependency and therefore an operator decision. Not assessed
further here.

**M6 -- model checking and deterministic concurrency tests.**
`testing/synctest` is generally available since Go 1.25 and runs goroutines in
an isolated bubble with a fake clock [W]; the module is on Go 1.27. It tests
the real code. A model in TLA+ (TLC explicit-state, Apalache symbolic [W])
checks the algorithm instead. For a 50-line scheduler the model is an
afternoon; my throwaway Python model found F2. The capsule lifecycle and the
credential state machine are the other two places where a model would earn
its keep. A model checker needs no place on the host: it can run as a lane
step in a pinned image.

**M7 -- symbolic protocol analysis (Tamarin, ProVerif).** This checks the
design, not the code: the keyless flow plus strike's own claims ("the
registry can deny but not deceive", "engine-dependent data cannot reach the
sealed layer"). ProVerif work on transparency protocols models Merkle trees
directly. [W] The Sigstore threat-model page reports a threat-modeling
exercise and points to a paper with a similar one [W]; I found no symbolic
proof of the keyless protocol, which is not the same as none existing. Worth
doing once, because design errors are the expensive ones after a wire freeze.
Needs a specialist; not a task for the executor.

**M8 -- deductive verification of Go (Gobra).** Gobra describes itself as a
prototype and supports a subset of Go. [W] The strongest result -- parts of
WireGuard's Go implementation verified against a Tamarin model through
generated I/O specifications -- came from the research group behind the tool.
[W] For a single-operator project with an AI executor, the annotation burden
and tool fragility outweigh the gain. Conceivable for a pure core of a few
hundred lines; I would not plan with it. [J]

**M9 -- a verified twin in Rust.** The repository already expects a Rust
verifier. Its pure core -- bundle verification, verdict, encoders -- is where
literal formal verification is realistic. Kani is a bit-precise model checker
for Rust whose proof harnesses resemble property tests and which checks
panics and overflow automatically; it is released every two weeks and was
presented at ASE 2026. [W] Verus aims at full functional proofs, at a higher
annotation cost. [J] The Go core and the Rust core then check each other through shared
vectors. This is the route by which "verified building block" can become
literally true for tier A.

**M10 -- types and lints.** Permanent and free at run time: opaque types (E3),
arch-lint closure rules (E1), a socket rule (E6), exhaustive switches over
unions. They also survive refactoring by an AI executor, which tests written
alongside the code do less reliably. [J]

**What not to do.** Do not verify cryptographic primitives. Do not start with
a proof assistant. Do not attach a method to code that has not been made
small first -- the result is a proof about a moving target.

## 7. A possible order

Stage 0 -- small and before the beta tag, because the project's own bar
demands it:

- F1 and F2 with their gating tests;
- F4 as a total parser instead of a prefix test;
- F5 decided: removed, or typed and validated;
- F6: each claim corrected or recorded as a limitation;
- F3 decided: framing fixed, or cache soundness declared as a limitation.

Stage 1 -- before item-0168 builds on the verifier:

- E1 (leaf core) and V2 (verdict as a ratified table);
- fuzz targets and the exhaustive Merkle test on the core (item-0194 covers
  the fuzzing half);
- the property list of section 4 as an accepted record, so "verified" has a
  referent.

Stage 2 -- after beta:

- the Rust core with Kani, differential against Go;
- a scheduler model, if the scheduler grows beyond fire-at-zero;
- one symbolic analysis of the attestation design.

## 8. Decisions that belong to the operator

1. What "trusted/verified" is measured against: agreement with a reference
   implementation, a written property list, or a machine-checked proof. The
   answer changes the method and the cost by an order of magnitude each.
2. Whether a new toolchain (TLA+, Kani, a property-testing library) may enter
   at all, and if so only as lane steps in pinned images.
3. E1: where `FulcioExtensions` lives (schema change or local struct).
4. F1: guards, length check, or delegation to x/mod.
5. F3: cache key as a CUE contract, or a declared limitation for beta.
6. F5: remove capture mounts or type them.
7. F6, first row: the mandatory verification set for the Rekor v2 receipt is
   undecided by ADR-013's own amendment. SECURITY.md needs wording that holds
   until an ADR decides it.
8. E3: opaque primitive types versus types generated from CUE.
9. E7: isolation of the cataloger under ADR-040.
10. F7: whether the statements of one deploy should be bound to each other,
    given that the attest wire freeze is in effect.

On the question itself: it would have been sharper with the adversary named
(registry, engine, step code, lane author) and with "verified" pinned to one
of the three meanings in decision 1. I answered for all four adversaries and
ranked by the first meaning that is affordable.

## 9. References

Primary sources consulted on the web, 2026-12-10 and 2026-12-11.

- RFC 9162, section 2.1.3.2, verifying an inclusion proof.
  https://www.rfc-editor.org/rfc/rfc9162
- sshd(8), OpenBSD manual, LOGIN PROCESS and AUTHENTICATION.
  https://man.openbsd.org/sshd.8
- git-shell(1).
  https://www.kernel.org/pub/scm/git/git-htmldocs.git/tree/git-shell.txt
- Go crypto/tls, documentation of `Config.InsecureSkipVerify`.
  https://go.dev/src/crypto/tls/common.go
- Go fmt package documentation (Stringer rules, unexported fields).
  https://go.dev/src/fmt/doc.go
- Go debug/elf package documentation (security note).
  https://pkg.go.dev/debug/elf
- Go debug/buildinfo package documentation (no security note of its own).
  https://pkg.go.dev/debug/buildinfo
- Go fuzzing. https://go.dev/doc/security/fuzz/
- testing/synctest; "Testing Time (and other asynchronicities)", The Go Blog,
  2025-08-26. https://go.dev/blog/testing-time
- golang.org/x/mod/sumdb/tlog. https://pkg.go.dev/golang.org/x/mod/sumdb/tlog
- transparency-dev/merkle, proof verification.
  https://github.com/transparency-dev/merkle
- go-yaml/yaml, archived 2025-04-01; successor module `go.yaml.in/yaml`.
  https://github.com/go-yaml/yaml
- sigstore-conformance. https://github.com/sigstore/sigstore-conformance
- Sigstore threat model. https://docs.sigstore.dev/about/threat-model/
- Disselkoen et al., "How We Built Cedar: A Verification-Guided Approach",
  FSE 2024. https://arxiv.org/abs/2407.01688
- Gobra. https://github.com/viperproject/gobra
- Arquint et al., "Sound Verification of Security Protocols: From Design to
  Interoperable Implementations", IEEE S and P 2023.
- Cheval, Moreira, Ryan, "Automatic verification of transparency protocols",
  EuroS and P 2023.
- Delmas et al., "Kani: A Model Checker for Rust", ASE 2026.
  https://arxiv.org/abs/2607.01504
- Hance, "Verifying Rust code with Verus", FMCAD 2026.
- Apalache. https://github.com/apalache-mc/apalache
- TLA+ tools. https://lamport.azurewebsites.net/tla/tools.html
