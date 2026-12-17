# ADR-041: The lane as verification policy

## Status

Accepted.

## Context

ADR-040 established the keyless attestation producer: every deploy emits
DSSE-signed in-toto statements bound to ephemeral Fulcio identities, logged in
Rekor v2 and timestamped by an RFC3161 TSA. The consumer half -- the offline
verifier that checks such a bundle without contacting strike or the engine --
is what makes "runtime is attested" a checkable promise rather than an
assertion. Building it forces a question the producer never had to answer:
where does a verifier get its trust inputs?

Two inputs can never come from the artifact under verification, because taking
them from it makes verification circular:

- The **signature trust root** -- the Fulcio CA, the Rekor log key, the TSA
  certificate. If it travelled inside the bundle, the bundle would carry its
  own grounds for being trusted, and every self-consistent bundle would
  verify.
- The **expected signer identity and issuer**. They are recorded in the
  bundle's provenance, but checking the bundle against its own recorded
  identity only asks "was this signed by whoever signed it". Anyone with any
  valid OIDC account can mint such a bundle for any artifact. This is the
  failure cosign's mandatory identity and issuer flags exist to prevent.

Everything else a verifier needs is derivable from the artifact reference or
the lane: the bundle (Rekor and OCI referrers at the digest), the subject (the
digest itself), the deploy targets (the lane's deploy methods).

There are two primary verification use cases, and they differ in who holds the
policy:

- **Consumer (UC1).** "I have an image; is its signature valid and from whom I
  expect?" The caller knows only the artifact reference. The two irreducible
  inputs must be supplied explicitly.
- **Operator (UC2).** "I have a lane.yaml; did the artifacts in the target
  registry come from this lane, under the identity it declares?" The caller
  holds the intent and checks the registry against it. This checks strictly
  more than UC1: not only "validly signed" but "produced by this lane" -- a
  claim the sealed statement supports because it carries the lane identity.

A valid lane already declares almost everything UC2 needs. The OIDC signing
identity (issuer, identity) is mandatory in the lane and is carried verbatim
into the sealed provenance. The keyless endpoints are mandatory. What the lane
does not declare is the signature trust root, and the omission is not an
oversight but the asymmetry of the two PKIs involved: the lane declares
**transport anchors** -- the TLS identities under which the producer reaches
Fulcio, Rekor, and the TSA -- while the verifier needs **signature roots** --
the CA and keys that signed the leaf and the log. In the local harness these
are literally different artifacts: the transport anchor is the Caddy root; the
signature roots are exported separately. The producer needs only the transport
anchors (it is issued its leaf over the secured channel); the verifier needs
only the signature roots (it contacts no service). Neither set derives from
the other.

The cosign UX burden is not that these inputs must be external; it is that
cosign has nowhere to declare them and so demands them re-typed on every
invocation. strike has that place: the lane.

## Decision

1. **Two inputs are irreducibly external to the artifact: the signature trust
   root and the expected identity and issuer.** A verifier never sources
   either from the bundle under check.

2. **For the consumer (UC1), both are explicit parameters.** Verifying an
   image reference takes an explicit trust root and explicit identity and
   issuer. The reference is digest-pinned; a tag is a parse error, consistent
   with the digest-pinning principle, because a registry's tag resolution
   could substitute an older, legitimately signed artifact.

3. **For the operator (UC2), the lane is the policy source.** A lane already
   declares the expected identity and issuer; the signature trust root is
   added to the lane, declared **digest-pinned by reference**, so a verifier
   holding the lane needs no further policy input. Verification by lane
   requires no sigstore-shaped flags.

4. **An explicit trust root always overrides the lane-declared one.** The lane
   default serves the operator who trusts their own lane; the override serves
   the consumer who does not, and the auditor who pins an independent root.

5. **The lane is bound to its attestations by lane_digest: the raw sha256 over
   the lane file bytes**, computed by the control plane at parse time over the
   same bytes the parser consumes, and sealed (Layer V). The digest is over
   raw bytes, not a canonical form: no canonicalization machinery in the
   verifier, and the resulting semantics are correct for UC2 -- verification
   is versions-sharp, so artifacts built from an older lane revision fail
   against today's file, and that older revision is what git supplies when it
   is the question being asked.

6. **The producer enforces the declared identity fail-closed.** Before any
   Fulcio contact, the ambient token's subject must equal the lane-declared
   identity, or the deploy aborts. The token is the observation, the
   declaration the expectation; a mismatch is caught at the source rather than
   hours later at the verifier.

7. **The trust placed in the lane file is explicit, not implicit.**
   Parameterless lane verification answers "do the registry artifacts match
   THIS file and the policy IN it". Whoever can edit the lane sets the policy;
   for UC2 that is correct by definition, because the lane is the referent of
   the question. The consumer who cannot make that assumption uses UC1's
   explicit inputs, and an explicit trust root overrides the file in either
   case.

## Consequences

- The lane schema gains a digest-pinned signature-trust-root declaration, and
  the sealed lane_ref field becomes lane_digest, populated for the first time.
  The predicate's hand-mirrored Go types and the crossval fixtures follow.

- This refines ADR-040's stance that the sigstore trust root is purely a
  verification-time parameter: it remains a verification-time input, but the
  lane may now name it, digest-pinned, so a verifier can be handed one file.
  Because the reference is digest-pinned, rotating a trust root is a visible
  lane edit -- which is correct, since changing the roots that ground every
  signature is a policy change, not a configuration tweak.

- The convenience of parameterless UC2 carries a real trust concentration: an
  attacker who can rewrite the lane (identity to their own, roots to their
  own) produces artifacts that match the rewritten file perfectly, and a
  verifier run against that file reports success. With a privately rooted,
  independently supplied trust root, a tampered lane is contained because the
  attacker holds no certificate under that root. The default collapses both
  onto one file; the mitigation is that UC1's explicit inputs remain for the
  distrustful consumer, the override always wins, and the lane belongs under
  review and ideally a signed commit. The positive form of the same fact:
  lane_digest over a git-signed lane is the link from signed commit to
  deployment outcome that the broader ecosystem lacks.

- The registry is not trust-bearing for the verdict. It can withhold a bundle
  (turning a verification into "no attestation found", which is fail-closed)
  but it cannot forge one; a valid verdict requires a cryptographic break, not
  registry cooperation. A consumer-facing verify tool may therefore reach the
  registry over the system CA without weakening the verdict -- a posture
  distinct from the lane's peer egress, where the system CA is an explicit
  opt-in.

- Multiple statements (sealed, engine-context, informational) may hang off one
  digest. The verdict is fail-closed in both directions: the sealed statement
  must be present and valid, every other present statement must be valid, and
  zero bundles is a failure, not a pass.

## Supersedes and extends

Extends ADR-040 (keyless attestation) by defining its consumer half and the
policy inputs verification requires. Refines, without superseding, ADR-040's
note that the sigstore trust root is declared nowhere in the lane: the lane
may now declare it, digest-pinned, as the default UC2 policy source, with an
explicit override.

## Principles

- Runtime is attested -- this ADR defines the consumer that makes the
  attestation checkable offline, closing the producer-to-verifier loop.
- Identity is asymmetric -- the lane's transport anchors (producer-side) and
  the signature roots (verifier-side) are different PKIs; neither derives from
  the other, and the verifier needs only the latter.
- External references are digest-pinned -- the lane-declared trust root is
  pinned by digest, and lane_digest is the content address of the lane file
  itself.
- CUE first -- the lane, defined in CUE, is the policy source; the identity,
  the keyless endpoints, and the trust-root reference are schema, not flags.
- Observation over declaration -- verification observes the registry artifacts
  against the lane's declarations, and the producer's fail-closed identity
  check measures the observed token against the declared identity.
- Enforcement is structural, not discretionary -- the circular inputs cannot
  be sourced from the artifact, and the declared-identity check is fail-closed
  in the signing path, not a verifier-side afterthought.
- Code is liability -- lane_digest is raw bytes with no canonicalization
  machinery, and the verifier reuses the existing core rather than growing a
  parallel path.

## Amendment 2026-08-31 -- the peer-egress contrast clause named a mode that does not exist

The registry-reachability consequence contrasts the verify tool's
posture with "the lane's peer egress, where the system CA is an
explicit opt-in". No such opt-in exists: the peer trust vocabulary
is closed at `certFingerprint | caBundle`, `system_ca` is rejected
by name, and ADR-021's system-CA deferral is in force (its dated
deferral-verified note carries the evidence). The distinction the
clause draws is right and stands -- the registry is not trust-bearing
for the verdict, so system-CA transport there weakens nothing --
only the stated reason for the contrast was wrong, and the corrected
reason is stronger.

**Supersedes, in the Consequences above:** "where the system CA is
an explicit opt-in" is read as "where the system CA is not available
at all: every peer requires an explicit fingerprint or CA bundle
(ADR-007, ADR-021)".

## Amendment 2026-09-01 -- the two ADR-040 citations: the stance was never written there

This ADR twice attributes a written position to ADR-040: the
Consequences cite "ADR-040's stance that the sigstore trust root is
purely a verification-time parameter", and the closing "Extends
ADR-040" paragraph cites "ADR-040's note that the sigstore trust
root is declared nowhere in the lane". ADR-040 contains neither --
no trust-root statement and no such note, verified at every state
this review examined -- and its revision practice is append-only
markers, so a silent removal is implausible; whether a pre-corpus
draft carried the wording is a history question this note does not
decide. The position itself is real and already stated in this ADR's
own Context: "What the lane does not declare is the signature trust
root, and the omission is not an oversight but the asymmetry of the
two PKIs involved" -- a fact of the design ADR-040 realizes (the
lane declares the OIDC signing identity, ADR-040 D5; never a
verifier trust root), left unwritten there.

**Supersedes, in the Consequences above:** "ADR-040's stance that"
is read as "the pre-existing design position -- stated in this ADR's
Context, not in ADR-040 -- that". **Supersedes, in the "Extends
ADR-040" paragraph above:** "ADR-040's note that the sigstore trust
root is declared nowhere in the lane" is read as "the position this
ADR's Context states, that the sigstore trust root was declared
nowhere in the lane".

## Amendment 2026-10-29 -- decision 6: the abort point is the issued certificate

[ADR-057](ADR-057-release-authorization-two-signatures.md) D2 declares the
builder identity as a provider-neutral tuple -- issuer, SAN, and a closed
block of Fulcio extension pins -- and matches it against the certificate
Fulcio issued, because claim names differ per OIDC provider and the
certificate is what the verifier will see. Fail-closed is preserved; the
abort point moves. ADR-057 also extends this record by a second signer
role (`approvers`) and a second verifier profile (ADR-057 D3, D7);
decisions 1 to 5 and 7 apply to both roles unchanged, and the explicit
trust-root override of D4 is the retroactive channel for the approver's
issuing authority (ADR-057 D3).

**Supersedes, in decision 6 above:** "Before any Fulcio contact, the
ambient token's subject must equal the lane-declared identity, or the
deploy aborts. The token is the observation, the declaration the
expectation; a mismatch is caught at the source rather than hours later
at the verifier." is read as: "Before any Fulcio contact, the ambient
token's `iss` must equal the lane-declared issuer; before the first
signature, the leaf certificate Fulcio issued -- its SAN and its issuer
extensions -- must match the lane-declared identity tuple of ADR-057 D2,
or the deploy aborts. The certificate is the observation, the declaration
the expectation; a mismatch is caught at the producer rather than hours
later at the verifier."

## Amendment 2026-11-08 -- strike verify reads anonymously by default; a registry token is presented to its target only

strike verify reads the subject's referrers, and a trust-root image when one
is named, from a registry. By default, in UC1 and in UC2, it reads
anonymously, through the system resolver and the system roots. This is the
design, not a fallback. verify is the consumer's act, outside any lane run:
the lane is its verification policy (decision 3), not a declaration of its
network, and nothing about registry identity is declared for it. The
resolver and the anchors a lane declares bound a lane run only
([ADR-029](ADR-029-peers-are-container-egress.md) amendment 2026-11-06).
What verify reads is trusted through the digest pins of the subject and the
trust root and through the keyless verification of every bundle, never
through the transport.

A private repository is read under a registry token the invocation names,
never one the lane names: `--registry-token` takes a source, `env://NAME`
or `file://path`, and verify reads no lane secret. The token is checked
before any use against the lifetime bound of
[ADR-058](ADR-058-registry-client-identity-workload-token.md) D4, and in
UC2 its audience must not contain the lane's oidc audience (ADR-058 D3). It
is presented to one registry, the target, through the credential transport
of the ADR-058 amendment of 2026-11-08, so any redirect of a request
carrying it fails, and the subject must live on the target. The target's
chain is verified against an anchor, still through the system resolver: in
UC2 the anchor of the registry deploy `--deploy-step` selects, a flag that
may be omitted when the lane has one registry deploy; in UC1 the root CA
certificate `--registry-ca` names, one certificate that signed itself.
Every other registry, a trust root on another host included, is read
anonymously, as without a token.

A registry may list a referrer late
([ADR-051](ADR-051-deploy-as-sealing-point.md) amendment 2026-11-08).
verify repeats its referrer read, with the backoff and the bound of the
deploy's read-after-write, while a layer whose absence would fail the
verdict is not listed, and never waits for a layer whose absence would not.

## Amendment 2026-11-12 -- strike verify reads anonymously, without exception, and confirms the subject is served

**Supersedes, in the amendment of 2026-11-08 above:** the paragraph that
begins "A private repository is read under a registry token the
invocation names" is withdrawn.

strike verify reads anonymously in UC1 and UC2, from every registry, and
holds no secret. `--registry-token` is removed, and with it
`--deploy-step` and `--registry-ca`, which said where the token is
presented. The first paragraph of that amendment says why this costs no
trust: what verify reads is trusted through the digest pins and the
keyless verification, never through the transport. A private repository
cannot be verified with strike verify. Its provenance layers stay
verifiable with cosign under the consumer's own registry credentials.

verify also confirms that the subject manifest is served. It sends an
anonymous HEAD of the subject, repeated with the backoff and the bound
of the retry paragraph while the HEAD answers 404. A subject that is not
served is FAIL. A registry may keep listing the referrers of a subject
it no longer serves; this was measured on zot v2.1.22
(`docs/research/adr-058-publication-measurements.md`). Without the HEAD,
a pass would say nothing about whether the digest can still be pulled.

The retry paragraph stands.

## Amendment 2026-12-12 -- Considered Options (retrospective)

Written under [ADR-061](ADR-061-decision-records-and-claims-ledger.md)
decision 2. It changes no decision text and makes no decision; the
form of the trust root is decided separately. It records the options
decision 3 should have weighed and what was missed when it was taken.

### Drivers, as they apply to decision 3

- DR1 Complete policy: a verifier holding the lane needs no further
  policy input (decision 3).
- DR2 Content-addressed anchor: the anchor is bytes the lane commits
  to, never ambient host state and never the artifact (decision 1;
  since `669eca89` the verify path reads no host-local file).
- DR3 Visible rotation: a change of roots shows in review
  (Consequences).
- DR4 Size: the lane carries every other anchor at the size of one
  certificate; the resolver root of the bootstrap lane is 877 bytes.
  The public-good `trusted_root.json` of sigstore/root-signing on
  2026-12-11 has 6787 bytes, and its smallest current subset about
  3.9 KB.
- DR5 Structure: what the lane carries is validated by strike's
  contract when the lane is parsed.
- DR6 Upstream coupling: the trusted root is an upstream exchange
  format (the `TrustedRoot` message of sigstore protobuf-specs). Every
  copy of its structure on strike's side must follow upstream.
- DR7 No extra service: neither the verifier nor the producer contacts
  a service only to obtain the anchor.
- DR8 No foreign tooling: the operator gets the anchor into the lane
  without a tool strike does not provide.

### Options

- O1 By value: the trusted root in the lane. Meets DR1, DR2, DR7 and
  DR8, and DR3 in full: the diff names the authority that changed.
  Fails DR4. Under DR5 it needs a CUE replica of the upstream message,
  which works against DR6. By reading at `f2f5713`, the official
  document fails on that path today: the closed replica has no field
  for the `subject` its authorities carry, and the verifier accepts
  only Ed25519 log keys, while its Rekor v1 entry carries a P-256 key.
- O2 Digest-pinned by reference to a single-layer OCI image, as built
  (`75807b83`; the override moved to the same form in `669eca89`).
  Meets DR2 and DR4. Meets DR1 only with registry access, so DR7 fails
  for the verifier and for the base-SBOM check of the producer. DR3
  holds only as a change of digest. DR5 does not hold: the structure
  is checked at use by the upstream protobuf decoder, not by the
  contract at parse. DR8 fails: the image form is a strike convention,
  no strike command publishes it, and the image must sit in an
  anonymously readable registry (amendment 2026-11-12).
- O3 Not in the lane: the anchor is always supplied at verify. Fails
  DR1.
- O4 Not weighed at the time: digest-pinned by reference to the
  content-addressed copy the issuing instance publishes. The Sigstore
  TUF repository serves every trusted root under
  `targets/<sha256>.trusted_root.json`. Meets DR2 and DR4, and DR8 for
  a public instance. DR1 and DR7 as O2, with a CDN in place of a
  registry. DR3 and DR5 as O2.

### What was missed

1. The decision was a choice among O1, O2 and O3. The record argues
   only against O3 (Consequences, the trust concentration); it gives
   no reason for O2 over O1. The roadmap of the same day kept O1 for
   testing and emergency override, and the code built both
   (`75807b83`).
2. DR4 and DR5 were never stated. Size first appeared on 2026-06-18,
   as an aside in a variant that was dropped, never as a reason.
3. The case made for the OCI form cited "Containers are the only
   storage". That principle governs artifacts that cross a step
   boundary, not policy inputs.
4. The verifier consumes the trusted root as published:
   `ParseTrustedRoot` decodes the upstream message. The by-value form
   added a closed CUE replica of the same message. Whether strike
   keeps a schema of its own for an upstream format was never decided.
5. The offline path rested on the consumer's file override. When
   `669eca89` removed it, only O1 stayed offline. This was not
   recorded.
6. The OCI form (one layer, no check of the media type, no publisher
   in strike) was settled in an implementation step and is recorded
   only in the comment of `FetchTrustRoot`.
7. O4 was not considered.
