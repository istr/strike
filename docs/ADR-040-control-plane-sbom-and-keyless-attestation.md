# ADR-040: Control-Plane SBOM Generation and Keyless Attestation

## Status

Accepted.

> **Amended by [ADR-051](ADR-051-deploy-as-sealing-point.md):** two
> decisions here are refined by their successor, in ADR-051's own
> words: SBOM generation (D1) moves from the pack step to the deploy
> step ("refining ADR-040 D1 from pack-implemented to
> deploy-generated"), and the control-plane push (D4) is realized
> for locally produced images -- the engine-push surface is removed
> in full (ADR-051 D4; recorded in detail on ADR-026), and the push
> destination is declared in the ADR-051 D6 shape. The pipeline
> point consolidates ("Signing, SBOM generation, push, and
> attestation happen once, at deploy, over the deployed payload");
> D1's cataloger, scoping, and in-process execution, the keyless
> signing chain, and the lane-level OIDC configuration are
> unchanged. ADR-054 revises ADR-051 D5, not this ADR; its marker
> sits on ADR-051.

## Context

The control plane targets SLSA Build Level 3 when the container engine is
trusted, and degrades to L2+ when it is not -- retaining every L3 property
except the two that are provably unreachable without engine trust: complete
externalParameters and build isolation. The attestation architecture has to
make that degradation real, not aspirational.

The organizing principle is identity, not keys, and authority, not
implementation. The control plane is the attestation authority: it acts on the
sealed, post-exit artifact from outside, and the untrusted build container never
describes itself. Established ecosystem tooling does the mechanical work
(sigstore / Fulcio / Rekor / in-toto / a syft-class cataloger); strike drives it
and reimplements none of it, and nothing strike emits lives outside that
ecosystem.

Two things in the current implementation violate this and are the reason for
this ADR:

- The SBOM is generated from the packed Go binary's buildinfo (ADR-019 decision
  step 1). That describes a Go binary, not the artifact: the subject is
  hardcoded "strike", the component set is Go modules only. For strike's actual
  artifacts -- container images carrying npm, Hugo, OS packages -- this either
  fails (no binary in the pack: the observed `read build info from "": no such
  file` crash) or produces a wrong SBOM (wrong subject, missing real
  components). It is also a trust-layer error: an SBOM contributed by the build
  container is engine-relayed untrusted content, never independently
  establishable.
- Signing uses an operator-held key (ADR-019 decision step 3, "the same key used
  for the image"). The target is keyless: short-lived Fulcio-issued certificates
  bound to an OIDC identity, where the only durable secret is the identity.

"Code is liability" shaped the library choices, which were measured rather than
assumed: an osv-scalibr import-surface spike and a keyless import-surface spike.

## Decision

### D1 -- The control plane generates the SBOM in-process over the sealed artifact

The cataloger is osv-scalibr, used as a modular library: strike imports only the
extractors its lane ecosystems require -- today the npm lockfile extractor
(`.../language/javascript/packagelockjson`) and the Debian dpkg extractor
(`.../os/dpkg`) -- never the `extractor/filesystem/list` aggregator, which pulls
all extractors. Extraction runs over an already-extracted root filesystem
(`fs.FS`), never scalibr's container-image or disk-image scanner.

To shed the disk-image filesystem cluster (go-diskfs, go-ext4-filesystem,
go-ntfs) that scalibr's `extractor/filesystem` walker pulls unconditionally via
`embeddedfs/common`, strike drives the extractors through a thin in-process
`fs.FS` walker of its own (on the order of one hundred lines). The audited
extractors and the converter remain upstream; only the walk is strike's. This is
the project's "a little copying is better than a little dependency" applied
deliberately. In parallel, an upstream PR decouples `embeddedfs/common` from the
walker; once merged, strike drops its walker and returns to the upstream entry
point.

Output uses scalibr's converters in both formats: CycloneDX is canonical
(`application/vnd.cyclonedx+json`), and SPDX 2.3 is produced as a first-class
output -- it is a real requirement for certain consumption scenarios, not
hypothetical. cyclonedx-go ceases to be a direct strike dependency; it remains
transitive via scalibr at the identical version strike already pins (v0.11.0).
The SBOM document is canonicalized -- deterministic serial number and document
namespace, SOURCE_DATE_EPOCH timestamp, stable component ordering -- so that
byte-identical inputs yield byte-identical SBOMs.

The SBOM is a sealed (layer V) claim: it is produced from bytes the control
plane holds -- the image it assembled in-process, the same bytes it pushes and
whose digest it computes -- so it survives no-engine-trust. Base-image
components are obtained either from the base's own signed SBOM referrer (an
E-to-V lift by consumer-verifiable signed-digest dereference, using ADR-019's
resolution order, which is retained) or by cataloging the control-plane-pulled
base layers in-process; both are layer V.

The buildinfo `GenerateSBOM` path is removed in its entirety -- this is a
deletion, not a fix. A directory output that wraps with no file content is
surfaced at the producing step as an INFO line (the class of the original
crash), without affecting any verification.

**D1 amendment (measured; supersedes the mechanism above, not the decision).**
The decision stands: the control plane catalogs the sealed artifact in-process
over an `fs.FS`, emitting canonical CycloneDX and first-class SPDX 2.3 as
layer-V claims; the buildinfo path is removed; an empty directory output is an
INFO line. Two import-surface measurements revised the mechanism. First,
osv-scalibr's extractors cannot be imported without the disk-image cluster:
every filesystem extractor imports `extractor/filesystem -> embeddedfs/common
-> go-diskfs/go-ext4/go-ntfs` at import time, so the thin walker -- which
replaces only the walk -- cannot shed it, correcting the spike's conclusion.
Second, scalibr's converter-only path, while free of the disk-image cluster,
was measured to add ~12 modules / ~3--5 MiB, including a full go-git
implementation pulled for gitignore support strike never uses, plus go-funk,
osv-schema, and stringset, purely to call two converter functions. osv-scalibr
is therefore not used. Instead, strike parses `package-lock.json` and dpkg
`status` in strike-owned native parsers (lockfiles and the dpkg status database
are simple, documented formats; "a little copying is better than a little
dependency", with the option to lift an audited parser file under its
Apache-2.0 license with attribution rather than import a module), and renders
CycloneDX via `cyclonedx-go` and SPDX 2.3 via `spdx/tools-golang` (its model and
JSON sub-packages only, avoiding the RDF and YAML dependencies). The conformant
serialization stays in those libraries; strike owns only the field mapping.
`cyclonedx-go` therefore remains a direct dependency, revising the original note
above that it would become transitive; `spdx/tools-golang` and
`package-url/packageurl-go` are added as focused direct dependencies. The
modular repo-manifest collector `git-pkgs/manifests` was evaluated and deferred:
it targets declared repo manifests and lockfiles rather than an image's
installed-package state, does not cover the dpkg installed-package database, and
is pre-1.0 single-maintainer -- revisit only if strike moves toward broad
repo-source multi-ecosystem cataloging.

### D2 -- Signing is keyless, driven in-process

Identity is gated by hardware at the IdP, not by holding a key. A FIDO2 token
enforces user verification at the OIDC provider via WebAuthn; strike is
FIDO2-agnostic, exactly as cosign is. The keyless chain is intact: OIDC ->
ephemeral key -> Fulcio short-lived certificate -> DSSE -> Rekor v2. The only
durable secret in the chain is the OIDC identity.

strike drives this chain in-process as Go libraries, never by spawning the
cosign CLI (no exec, no shell). Per the keyless import-surface spike, the
composed library set covers the full flow -- sigstore-go/pkg/sign (ephemeral
keypair, Fulcio, DSSE, Rekor v2 upload, bundle assembly), sigstore/pkg/oauthflow
(the interactive OIDC flow), and go-containerregistry (referrer attach, already
a strike dependency). Rekor v2 (tile / Tessera) is supported in-process by these
libraries. The composed set is chosen over importing cosign-as-a-library: it
covers the same flow at roughly one third the binary size and without the cloud
KMS provider clusters (AWS, Azure, GCP) that cosign-as-a-library drags in
through its CLI option and timestamp paths.

> **Amendment (3b, as built).** The import-surface measurements of the 3b
> spikes revised the composed-library conclusion above. The producer is
> hand-rolled: protobuf-specs (bundle and DSSE protos), rekor-tiles'
> generated proto types only (a plain HTTP POST replaces `pkg/client`,
> whose transport drags Docker-credential and OTLP modules into the
> graph), and `digitorus/timestamp` for RFC3161 -- both promotions of
> already-indirect modules, so no new module entered go.mod. sigstore-go
> is confined to test-only use as the crossval oracle and appears nowhere
> in the production compile graph. `sigstore/pkg/oauthflow` is not
> imported at all: the token is ambient (`SIGSTORE_ID_TOKEN`, D-3b-4),
> never interactive. Rekor v2 supplies no integrated timestamp; trusted
> time is the TSA's RFC3161 token carried in the bundle.

### D3 -- Attestations are cosign-compatible OCI referrers, layered by trust

ADR-037 establishes two trust layers toward the engine -- V (verify or observe;
the no-false-positive layer, produced or independently re-verified by the
control plane) and E (engine-dependent; exposed to a silent false negative).
strike's attestation carries these two plus an informational bucket that never
gates a verification. All three are realized as separate attestations in the
standard ecosystem, so the layer boundary is physical rather than a convention
inside one signature:

- The sealed (V) layer is a standard SLSA Provenance v1 predicate:
  externalParameters (the lane plus its digest-pinned inputs, including the
  declared OIDC identity), resolvedDependencies (control-plane-computed input
  digests), runDetails.builder (the control-plane identity). Verifiable by any
  SLSA verifier and by `cosign verify-attestation`.
- The engine_dependent (E) layer is a separate predicate of a strike-defined
  type (for example `strike.dev/predicates/engine-context/v1`), co-attached as
  its own referrer: engine identity, transport fingerprint, engine-reported
  actions. Because it is physically separate, the sealed provenance verifies
  without trusting any engine-relayed claim.
- The informational layer rides as byproducts -- signed, but never gating a
  verification exit.

Per-layer verification exit is expressed as which predicates `strike verify`
requires per trust mode: under engine trust it requires both V and E; under
no-engine-trust it requires only V; informational never gates. The L3-versus-L2+
distinction surfaces precisely here -- whether the E predicate is trusted -- and
that single switch gates exactly the two L3-only properties (build isolation and
complete externalParameters). ADR-013 is retained: sealed.rekor is not part of
the signed payload and is stripped before signature verification.

### D4 -- The control plane owns the registry push

strike pushes the assembled image to the registry itself, via
go-containerregistry remote.Write. The engine may still pull by digest for now,
but it never pushes. Signing and referrer attach happen after the
control-plane push, on the registry digest, so the signature covers the artifact
as it exists in the registry. The payload on the wire is what is attested.

### D5 -- Lane-wide OIDC identity, pinned, flowing into the attestation

A new CUE schema element declares the signing identity at lane scope -- the
keyless successor to the SignConfig that was removed earlier:

```cue
#OIDCConfig: {
	@go(OIDCConfig)
	issuer:    string @go(Issuer)     // iss / issuer-url; local IdP for testing, real IdP later, config only
	client_id: string @go(ClientID)   // aud
	identity:  string @go(Identity)   // expected SAN subject Fulcio writes into the cert
	trust:     #TLSTrust @go(Trust)  // pin the IdP endpoints (cert fingerprint / CA bundle), like resolver.trust
}
```

attached to the lane as a required field, `oidc: #OIDCConfig @go(OIDC)`. It is
defined in CUE first; the Go type is generated.

The IdP is a declared peer: `trust` pins its endpoints with the existing
`#TLSTrust` trust-anchor type, so a man-in-the-middle IdP cannot mint tokens
strike will trust. The declared issuer and identity become a sealed claim in the
provenance, and `strike verify` cross-checks the Fulcio certificate against them:
cert issuer equals declared issuer, and cert SAN equals declared identity. The
identity is pinned by the lane, recorded in the attestation, and asserted at
verify -- and because the lane config is control-plane-controlled, this holds
without engine trust. JWKS / token-signing-key pinning is a deeper option
deferred for now; the endpoint anchor plus issuer and identity suffice for the
first cut.

## Consequences

- The original SBOM crash class is eliminated at its root: the buildinfo path is
  removed, not patched. The SBOM now describes the artifact, with a correct
  subject and real components, in two formats.
- strike's trusted binary grows by the measured marginal surfaces only. The
  scalibr-minimal surface prunes the container-runtime, vuln, TUI, weak-credential
  and resolution clusters; the B-walker additionally sheds the disk-image
  cluster. The keyless-composed surface prunes all cloud KMS clusters. Both were
  measured, not estimated.
- Output attestations are independently verifiable offline by cosign and SLSA
  tooling, without contacting strike or the original engine.
- SPDX is produced first-class alongside CycloneDX.
- `strike verify` is now well-defined by this ADR: referrers plus Rekor
  inclusion plus SLSA and SBOM predicate validation plus the issuer/identity
  cross-check, with per-layer exit driven by trust mode. This unblocks the
  verify track.
- The new `#OIDCConfig` element and the removal of the buildinfo SBOM path are
  breaking changes; acceptable pre-beta.
- Commit-to-artifact provenance for the npm ecosystem (the end-to-end target)
  remains future work. Cataloging gives the component inventory now; verifying
  npm's own sigstore provenance during cataloging or verify is a later layer,
  for which this architecture leaves room.

## Supersedes and extends

- Supersedes ADR-019's SBOM generation mechanism (Go buildinfo -> control-plane
  cataloging of the sealed image) and revises its signing (operator-held key ->
  keyless) and its format stance (CycloneDX-only generation -> CycloneDX and
  SPDX). Retains ADR-019's referrer attachment (OCI 1.1 referrer primary, cosign
  tag fallback) and its base-image SBOM resolution order.
- Extends ADR-037 (two trust layers toward the engine) by realizing its V and E
  layers, plus strike's non-gating informational bucket, as standard SLSA
  provenance and co-attached cosign referrers.
- Retains ADR-013 (sealed.rekor stripped before signature verification).
- Reintroduces, in keyless form as `#OIDCConfig`, the lane-level signing
  configuration removed with SignConfig.

## Principles

- Runtime is attested -- the SBOM and the runtime context are signed and logged,
  layered by what the control plane can independently establish.
- Identity is asymmetric, and the architecture is identity-first -- the signing
  identity (OIDC / Fulcio), the peer identities (trust anchors, now including the
  IdP), and the artifact identity (digest) are the load-bearing elements; there
  is no long-lived key to hold.
- Peers are declared -- the IdP is a declared peer with a pinned trust anchor.
- External references are digest-pinned -- the signature covers the registry
  digest the control plane pushed.
- Reproducibility is enforced -- the SBOM document is canonicalized.
- Code is liability -- the cataloger and the signing stack are composed from the
  leanest audited libraries that cover the task, measured by spike; the walker is
  chosen over a dependency.
- No exec -- the keyless flow runs in-process as libraries, never by spawning a
  CLI.

## Amendment 2026-10-25 -- D4: the engine never pulls

D4 reads "The engine may still pull by digest for now, but it never pushes."
The interim is over. The control plane also fetches external step images and
loads them into the engine (ADR-045, amendment of this date), and the engine
pull surface is removed from strike: the engine neither pulls nor pushes.

A consequence worth naming: the engine host's registry configuration --
mirrors, blocked and insecure registries, certificate directories,
credentials, and pull-time signature policy -- no longer applies to step
images. The lane's declared locator decides which registry the control plane
contacts; a mirror is declared by naming it, with the same digest, which
content addressing makes equivalent. The control plane's trust store governs
the fetch's TLS. Registries that require authentication are not reached.

## Amendment 2026-10-29 -- D2: the hardware-gating sentence is the builder's rule

[ADR-057](ADR-057-release-authorization-two-signatures.md) introduces a
second signer role beside the control plane: the approver, a verified
natural or legal person who authorizes a release with a key held on a
certified hardware signature-creation device under a qualified
certificate (ADR-057 D3, D9). D2's first sentence was written with one
signer in view and is scoped to that signer. The keyless chain, the
in-process library set, and the FIDO2 posture of the builder are
unchanged; the reversal for the approver role carries its reason in
ADR-057 D3 and does not reinstate the model ADR-043 retired, because the
key never enters strike and the chain anchors in a public trust list.

**Supersedes, in D2 above:** "Identity is gated by hardware at the IdP,
not by holding a key." is read as: "For the builder -- the control plane
signing the sealed statements of a deploy -- identity is gated by hardware
at the IdP, not by holding a key. For the approver of ADR-057, identity is
a qualified certificate on a hardware signature-creation device, pinned
in the lane as a leaf (ADR-057 D3)."

## Amendment 2026-11-01 -- D3: strike's referrers take the OCI 1.1 artifact form; the tag fallback is retired

D3 calls the attestations cosign-compatible OCI referrers. cosign found
them, but strike carried the artifact type only in the config media type
and left the manifest `artifactType` unset. A registry that derives no
type from the config -- measured for quay.io and Google Artifact Registry
([ADR-058](ADR-058-registry-client-identity-workload-token.md)) -- lists
such a referrer without one, and a client that filters by artifact type
drops it. From this date every referrer strike pushes, the statement
bundles and the SBOM documents alike, is an OCI 1.1 artifact in the form
the image specification gives for content without a configuration, the
form cosign produces: the manifest `artifactType` names the media type,
the config is the OCI empty descriptor (`application/vnd.oci.empty.v1+json`,
content `{}`), and a single layer carries the document under the same
media type. strike's reader selects its own bundles by the manifest
`artifactType` and the layer media type; the `dev.strike.statement`
annotation is unchanged.

The referrers tag fallback is retired on every referrer write and read.
As built, no cosign `.att` tag was ever read: the registry client's OCI
referrers tag scheme was the only fallback, and a write through it
creates a tag, which the digest-only model of
[ADR-057](ADR-057-release-authorization-two-signatures.md) D6 excludes. A
registry that does not answer the referrers API now fails the push and
the read with an error naming the registry. For base-image SBOMs this
narrows the resolution order of ADR-019 to the referrers API alone: "no
SBOM" stays non-fatal only when the API answers and lists no SBOM
referrer, and a base image held in a registry without the API fails the
deploy when the lane declares base-SBOM signers.

**Supersedes, in Supersedes and extends above:** "Retains ADR-019's
referrer attachment (OCI 1.1 referrer primary, cosign tag fallback) and
its base-image SBOM resolution order." is read as: "Retains ADR-019's
referrer attachment as OCI 1.1 referrers through the referrers API,
without a tag fallback, and its base-image SBOM resolution order reduced
to the referrers API."

## Amendment 2026-11-02 -- D2 and D5: the builder token is declared, the identity carries extension pins

[ADR-057](ADR-057-release-authorization-two-signatures.md) D2 declares the
builder's identity as issuer, SAN and a closed block of Fulcio extension
pins, and [ADR-058](ADR-058-registry-client-identity-workload-token.md) D4
bounds a delivered identity token by declaration and lifetime. The lane's
`oidc` block now carries both. `oidc.extensions` pins
`sourceRepositoryURI`, `sourceRepositoryDigest`, `sourceRepositoryRef`,
`buildConfigURI` and `runnerEnvironment`, each matched verbatim where
declared and ignored where not, and requires `sourceRepositoryRef` or
`sourceRepositoryDigest`. The producer checks the pins on the certificate
Fulcio issued, before the first signature, and `strike verify` checks
them on every provenance bundle, decoded on the same path as the issuer
extension. The sealed provenance keeps issuer and identity; the pins are
verifier policy. `oidc.token` names the `lane.secrets` entry that
delivers the builder token: the deploy reads it there, requires its
issuer to be the declared issuer, and refuses it when its lifetime
exceeds fifteen minutes, and no step may reference it. A base-SBOM
signer may declare the same extension block, optional and without a
minimum, because it admits a provider's SBOMs rather than binding a
release to a source, and a digest pin would bind a single build.

**Supersedes, in the 3b amendment of D2 above:** "the token is ambient
(`SIGSTORE_ID_TOKEN`, D-3b-4), never interactive" is read as: "the token
is delivered through the `lane.secrets` entry that `oidc.token` names,
read at the deploy under the lifetime bound of ADR-058 D4, never
interactive". **In D5 above:** "cert issuer equals declared issuer, and
cert SAN equals declared identity" is read as: "cert issuer equals
declared issuer, cert SAN equals declared identity, and every declared
extension pin equals the certificate's extension of that name (ADR-057
D2)".

## Amendment 2026-11-12 -- D3: the tag fallback stays retired, for its tag's mutability

The amendment of 2026-11-01 retired the referrers tag fallback because
"a write through it creates a tag, which the digest-only model of ADR-057
D6 excludes". From this date the model admits one tag per subject: the
retention tag of the
[ADR-057](ADR-057-release-authorization-two-signatures.md) amendment of
this date, never moved and never read. The fallback stays retired. Its
tag names an index that every referrer write rewrites and every
discovery read resolves, which puts a mutable reference on the discovery
path.

**Supersedes, in the amendment of 2026-11-01 above:** the sentence is
read as: "a write through it creates a tag that every referrer write
moves and every discovery read resolves, which the digest-only model of
ADR-057 D6 excludes".

## Amendment 2026-11-14 -- D3: the engine connection the control plane observes is sealed

D3 places the engine identity and the transport fingerprint in the
engine-context predicate. They are not there as built. Under the rule
of [ADR-037](ADR-037-two-engine-trust-layers.md) D2 that no record mixes
provenances unmarked, the engine identity record of
[ADR-012](ADR-012-engine-identity-capture.md) is split. What the control
plane observes of the connection itself -- its kind, how the engine's
server certificate was trusted and that certificate's identity, and over
mTLS the controller's own client certificate (`endpoint.#Engine`) -- is
sealed and rides in the SLSA provenance's externalParameters. What the
engine reports about itself, its version and rootless mode, is
informational. The engine-context predicate carries the engine-asserted
attribution of mediated connections to steps (peerAttribution) and
nothing else. The
[ADR-057](ADR-057-release-authorization-two-signatures.md) amendment of
2026-11-02 to D10 records the same placement.

**Supersedes, in D3 above:** "engine identity, transport fingerprint,
engine-reported actions" is read as: "the engine-asserted attribution of
mediated connections to steps (peerAttribution)"; "externalParameters
(the lane plus its digest-pinned inputs, including the declared OIDC
identity)" is read as: "externalParameters (the lane plus its
digest-pinned inputs, including the declared OIDC identity, and the
engine connection the control plane observes)".

## Amendment 2026-11-16 -- D1: SPDX is no longer produced, and strike owns a document's byte form; D3: the SBOM statement and the sealed additions (ADR-059)

**D1, superseded in part.**
[ADR-059](ADR-059-sbom-sealed-digest-and-signed-statement.md) D7 ends
the SPDX output. The guideline it takes as its measure admits SPDX from
3.0.1 only, and SPDX 3.0.1 on the pinned module was measured not to be
byte-identical over runs. strike generates CycloneDX only, at the
specification version ADR-059 D7 pins. `spdx/tools-golang` leaves
`go.mod`, and with it the JSON-LD module it imports. The base-SBOM
reader keeps accepting a base image's SPDX statement.

**D1, amended.** The CycloneDX library keeps the names, the structure
and the omission of a document. The byte form is strike's: every
document is the RFC 8785 serialization of what the library marshals,
written by the canonical serializer of the signing path (ADR-059 D2). A
document's serial number is derived from its content, and its `version`
is always 1. What a document carries follows ADR-059 D7: the image SBOM
is published at two levels, a top-level document and a delivery item
document, and the named regions and the base image are components of
both.

**D3, amended.** The SBOM statement of ADR-059 D2 stands beside the
three statements as a bundle referrer of the same subject, under the
same certificate. It is no layer of
[ADR-037](ADR-037-two-engine-trust-layers.md): it carries cosign's
predicate-type annotation and no `dev.strike.statement` annotation. The
sealed provenance gains three things in one freeze event:

- `runDetails.byproducts` names every SBOM document by its digest and
  carries the produced identities of the artifacts, which leave
  `resolvedDependencies` (ADR-059 D1);
- the external parameters gain the required `sourceDate` (ADR-059 D6);
- the builder gains the optional `version`, the commit of the strike
  source (ADR-059 D6).

**The verify consequence.** "SBOM predicate validation" is realized by
ADR-059 D4: the verdict checks every document the sealed provenance
names, every strike-annotated SBOM referrer and the SBOM statement, and
fails closed.

**Supersedes, in D1 above:** "and SPDX 2.3 is produced as a first-class
output -- it is a real requirement for certain consumption scenarios,
not hypothetical" is withdrawn. **In the D1 amendment above:** "emitting
canonical CycloneDX and first-class SPDX 2.3 as layer-V claims" is read
as: "emitting canonical CycloneDX as layer-V claims"; "The conformant
serialization stays in those libraries; strike owns only the field
mapping" is read as: "The names, the structure and the omission of a
document stay in the library; strike owns the field mapping and the
byte form". **In D3 above:** "The informational layer rides as
byproducts" is read as: "The informational layer rides as a statement
of its own". **In Consequences:** "SPDX is produced first-class
alongside CycloneDX" is withdrawn.

## Amendment 2026-11-17 -- D3: the sealed provenance gains the byproducts and the builder version (ADR-059, ADR-060)

The amendment of 2026-11-16 lists three things the sealed provenance
gains in one freeze event.
[ADR-059](ADR-059-sbom-sealed-digest-and-signed-statement.md) withdrew
the source date on 2026-11-17, before any statement carried it, and
[ADR-060](ADR-060-version-as-constant-of-the-source.md) decided the
builder version anew: the external parameters gain no `sourceDate`, and
the builder gains the required `version`, the version of strike. D1 is
unaffected: a document's timestamp is still the source date. A document
also names the version of its tool (ADR-060 D7).

**Supersedes, in the amendment of 2026-11-16:** "The sealed provenance
gains three things in one freeze event" is read as: "The sealed
provenance gains two things in one freeze event"; the entry "the
external parameters gain the required `sourceDate` (ADR-059 D6);" is
withdrawn; the entry "the builder gains the optional `version`, the
commit of the strike source (ADR-059 D6)." is read as: "the builder
gains the required `version`, the version of strike (ADR-060 D5)."

## Amendment 2026-12-05 -- D2: the builder token is read when the run starts (ADR-058 D4)

[ADR-058](ADR-058-registry-client-identity-workload-token.md) D4, as
amended on 2026-12-05, reads and checks the builder token once, when the
lane run starts, before its first step, as it does the registry token.

**Supersedes, in the amendment of 2026-11-02 above:** "read at the deploy
under the lifetime bound of ADR-058 D4" is read as: "read and checked when
the run starts, before its first step, under the lifetime bound of
ADR-058 D4".
