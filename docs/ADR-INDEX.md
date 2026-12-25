# Architecture Decision Records

This index lists strike's architectural decision records (ADRs) in
historical-logical order. Numbering is permanent: an ADR is never
renumbered. When a decision is revised in full, a new ADR is
created with a `Supersedes:` reference; the older ADR's status
changes to `Superseded by ADR-NNN`. When a decision is revised in
part, the newer ADR states which clauses it displaces, and the older
ADR keeps status `Accepted` with a qualifier: `Accepted; superseded
in part by ADR-NNN` when named clauses are displaced, or `Accepted;
amended by ADR-NNN` when wording, examples, or mechanism details are
revised without the decision being displaced.

The numbering is also a reading order. ADR-001 is the foundational
decision; later ADRs assume the earlier ones. Reading top-to-bottom
shows how the architecture was built up.

An ADR is content-stable: it is revised only by a later ADR that
sharpens or supersedes it, never by editing the original decision.
The revision is made visible on the older ADR without touching its
decision text: a `> **Superseded in part by ADR-NNN:**` or
`> **Amended by ADR-NNN:**` blockquote near the top for a partial
revision, or a status change for a full supersession. Dated,
append-only `## Amendment` sections inside an ADR are part of that
ADR and do not change its status; only revision by another ADR does.
Each accepted ADR drives the next implementation phase, either as a
single instruction or as its own roadmap.

The mapping from an ADR to the design principles it concretizes lives in
that ADR's `## Principles` section, and only there. That section is the
single authoritative source for the mapping; it is unidirectional
(`DESIGN-PRINCIPLES.md` does not list ADRs back). When a new principle is
discovered, the existing ADRs are examined for it and mapped by *adding*
the assignment to their `## Principles` section -- nothing else in a
settled ADR changes.

The "By principle" view below is a collected aggregation of those
self-tags, not an independent record. It can be regenerated mechanically;
at minimum, every instruction that completes an ADR verifies, in its
acceptance criteria, that this index reflects that ADR's `## Principles`
section. A CI guard (`make lint-doc`) fails when an ADR file is not
referenced here at all.

## By number

| #   | Title                                                              | Status   | Principles                                       |
|-----|--------------------------------------------------------------------|----------|--------------------------------------------------|
| 001 | [Container engine via REST API, not subprocess execution](ADR-001-engine-via-api-not-exec.md) | Accepted | No exec; No shell; Code is liability             |
| 002 | [No shell in the execution path](ADR-002-no-shell-in-execution-path.md)                       | Accepted | No shell; Code is liability                      |
| 003 | [Rootless end-to-end execution](ADR-003-rootless-end-to-end.md)                               | Accepted | No root; No exec                                 |
| 004 | [CUE schemas as the single source of truth](ADR-004-cue-as-single-source-of-truth.md)         | Accepted; superseded in part by ADR-042 | CUE first; Code is liability                     |
| 005 | [Hardened container profile, not lane-configurable](ADR-005-hardened-container-profile-non-configurable.md) | Accepted; amended by ADR-022, ADR-033 | No root; Code is liability; Peers are declared; Enforcement is structural |
| 006 | [Secrets are a typed primitive, not a string](ADR-006-secrets-as-typed-primitive.md)          | Accepted; amended by ADR-058 | Secrets are typed; Code is liability; Enforcement is structural |
| 007 | [Asymmetric identity for client auth and server trust](ADR-007-asymmetric-identity.md)        | Accepted; amended by ADR-058 | Identity is asymmetric; Peers are declared       |
| 008 | [Cryptographic primitives -- ECDSA P-256, scrypt + secretbox, crypto/rand](ADR-008-cryptographic-primitives.md) | Accepted; superseded in part by ADR-032; amended by ADR-043, ADR-059 | Digest-pinned references; Code is liability; Identity is asymmetric |
| 009 | [Bootstrap reproducibility proof via stage 2 / stage 3 binary equality](ADR-009-bootstrap-reproducibility-proof.md) | Accepted | Reproducibility is enforced; Digest-pinned references; No shell |
| 010 | [Typed DAG edges carry resolved references](ADR-010-typed-dag-edges.md)                       | Accepted | Code is liability; CUE first; Reproducibility    |
| 011 | [Host filesystem cannot enter the DAG](ADR-011-sources-elimination.md)                        | Accepted | Digest-pinned references; Code is liability; Reproducibility |
| 012 | [Engine identity captured in every attestation](ADR-012-engine-identity-capture.md)           | Accepted; superseded in part by ADR-040; amended by ADR-037, ADR-042 | Runtime is attested; Identity is asymmetric; Digest-pinned references |
| 013 | [DSSE envelope shape and Rekor submission](ADR-013-dsse-envelope-and-rekor.md)                | Accepted; superseded in part by ADR-040; amended by ADR-043 | Runtime is attested; Code is liability; Digest-pinned references; Identity is asymmetric |
| 014 | [Audit transport for forensic accountability](ADR-014-audit-transport.md)                     | Accepted | Runtime is attested; Secrets are typed; Code is liability |
| 015 | [All time access dispatched through internal/clock](ADR-015-internal-clock-dispatch.md)       | Accepted; amended by ADR-059 | Reproducibility is enforced; Code is liability; CUE first |
| 016 | [State-drift recording, not detection or action](ADR-016-drift-recording-posture.md)          | Accepted; amended by ADR-042, ADR-051 | Code is liability; Runtime is attested; Reproducibility; Digest-pinned references; Secrets are typed |
| 017 | [Cross-validation through golden vectors and JSON Schema export](ADR-017-cross-validation-vectors.md) | Accepted; amended by ADR-043, ADR-062 | CUE first; Reproducibility; Code is liability; Digest-pinned references |
| 018 | [Cryptographic test material is ephemeral](ADR-018-ephemeral-test-material.md)                | Accepted; amended by ADR-056 | Secrets are typed; Code is liability; Digest-pinned references |
| 019 | [SBOMs as OCI 1.1 referrer artifacts](ADR-019-sbom-as-oci-referrer.md)                        | Accepted; superseded in part by ADR-040; amended by ADR-051, ADR-059 | Runtime is attested; Digest-pinned references; Identity is asymmetric; Code is liability |
| 020 | [Storage driver selection and host environment plumbing](ADR-020-storage-driver-and-host-plumbing.md) | Accepted | No root; Code is liability; Digest-pinned references |
| 021 | [Deferred extensions](ADR-021-deferred-extensions.md)                                         | Accepted; amended by ADR-040, ADR-043, ADR-051 | Code is liability; Digest-pinned references      |
| 022 | [Network opt-in as a typed peer list](ADR-022-network-opt-in-as-peer-list.md)                 | Accepted; superseded in part by ADR-054; amended by ADR-028, ADR-029, ADR-033 | Peers are declared; Identity is asymmetric; CUE first; No root; Enforcement is structural |
| 023 | [Pointer arguments require justification](ADR-023-pointer-arguments-require-justification.md)  | Accepted; amended by ADR-043 | Code is liability                                |
| 024 | [SSH peer server-trust enforcement](ADR-024-ssh-peer-server-trust-enforcement.md)              | Superseded by ADR-038 | Peers are declared; Identity is asymmetric; No root; Code is liability; Enforcement is structural |
| 025 | [SSH peer client-identity enforcement](ADR-025-ssh-peer-client-identity-enforcement.md)        | Superseded by ADR-038; amended by ADR-058 | Identity is asymmetric; No root; Code is liability; Peers are declared; Enforcement is structural |
| 026 | [Containers as sole inter-step storage object](ADR-026-containers-as-sole-inter-step-storage.md) | Accepted; superseded in part by ADR-051; amended by ADR-045, ADR-046 | Containers are the only storage; Code is liability; Digest-pinned references; Reproducibility |
| 027 | [Subpath selection on inputs](ADR-027-input-subpath-selection.md) | Accepted | Code is liability; CUE first; Digest-pinned references; Reproducibility |
| 028 | [Step-Container Egress Mediation](ADR-028-step-container-egress-mediation.md) | Accepted; superseded in part by ADR-032, ADR-033, ADR-038, ADR-056 | No root; Peers are declared; Identity is asymmetric; Enforcement is structural; Runtime is attested; Code is liability; Observation over declaration |
| 029 | [Peers are container-egress contracts; the OCI peer type is removed](ADR-029-peers-are-container-egress.md) | Accepted; amended by ADR-033, ADR-038 | Peers are declared; Identity is asymmetric; Digest-pinned references; Enforcement is structural; Code is liability |
| 030 | [Controller-side connection recording follows the trust chain, not the connection count](ADR-030-controller-side-connection-recording.md) | Accepted; superseded in part by ADR-051 | Runtime is attested; Identity is asymmetric; Digest-pinned references; Code is liability; Observation over declaration |
| 031 | [pasta --splice-only Toolchain Dependency and Platform Support](ADR-031-pasta-splice-only-dependency.md) | Accepted | No root; Peers are declared; Digest-pinned references; Reproducibility; Code is liability; Enforcement is structural |
| 032 | [Peer TLS version floor](ADR-032-peer-tls-version-floor.md) | Accepted; superseded in part by ADR-062 | Restricted by default; Peers are declared; Code is liability |
| 033 | [SSH Peer Egress and Unified Capsule Mediation](ADR-033-ssh-peer-egress-and-unified-mediation.md) | Accepted; superseded in part by ADR-038 | Peers are declared; Identity is asymmetric; No root; Runtime is attested; Code is liability; Enforcement is structural |
| 034 | [Symlink Containment at Wrap and Mount](ADR-034-symlink-containment.md) | Accepted | Restricted by default; Reproducibility; Digest-pinned references; Code is liability; Enforcement is structural |
| 035 | [Build payload stays in the engine; outputs are workdir-volume projections](ADR-035-build-payload-in-engine.md) | Accepted; amended by ADR-036, ADR-046 | Containers are the only storage; Enforcement is structural; Reproducibility; Digest-pinned references; CUE first; Code is liability |
| 036 | [Engine-native step input delivery](ADR-036-engine-native-input-delivery.md) | Accepted; amended by ADR-046 | Containers are the only storage; Digest-pinned references; Reproducibility; Code is liability; Enforcement is structural |
| 037 | [Two trust layers toward the engine](ADR-037-two-engine-trust-layers.md) | Accepted; amended by ADR-041 | Runtime is attested; Identity is asymmetric; Code is liability; Reproducibility; Enforcement is structural; Observation over declaration |
| 038 | [Protocol-mediated SSH via a control-plane front](ADR-038-protocol-mediated-ssh.md) | Accepted; amended by ADR-062 | No shell; Peers are declared; Identity is asymmetric; Runtime is attested; Digest-pinned references; Code is liability; Enforcement is structural |
| 039 | [The deploy step as attestation root](ADR-039-deploy-step-as-attestation-root.md) | Accepted; amended by ADR-042, ADR-051 | Code is liability; CUE first; Reproducibility; Observation over declaration |
| 040 | [Control-plane SBOM generation and keyless attestation](ADR-040-control-plane-sbom-and-keyless-attestation.md) | Accepted; superseded in part by ADR-059; amended by ADR-051, ADR-057, ADR-060 | Runtime is attested; Identity is asymmetric; Peers are declared; Digest-pinned references; Reproducibility; Code is liability; No exec |
| 041 | [The lane as verification policy](ADR-041-lane-as-verification-policy.md) | Accepted; amended by ADR-057 | Runtime is attested; Identity is asymmetric; Digest-pinned references; CUE first; Observation over declaration; Enforcement is structural; Code is liability |
| 042 | [Field naming: camelCase, matching the attestation ecosystem](ADR-042-field-naming-camelcase.md) | Accepted | Runtime is attested; CUE first; Code is liability |
| 043 | [Retire keyed image signing and Rekor v1](ADR-043-retire-keyed-image-signing-and-rekor-v1.md) | Accepted | Code is liability; Runtime is attested; Digest-pinned references; Enforcement is structural |
| 044 | [Deterministic tier assignment for internal packages](ADR-044-tier-assignment-criterion.md) | Accepted | Enforcement is structural; Meaning is single-sourced; Code is liability |
| 045 | [Steps execute images only by pinned content digest](ADR-045-execute-only-by-pinned-digest.md) | Accepted | Digest-pinned references; Runtime is attested; Enforcement is structural; Code is liability |
| 046 | [A step with output produces exactly one canonical digest-pinned image](ADR-046-one-canonical-digest-pinned-image.md) | Accepted | Digest-pinned references; Containers are the only storage; Reproducibility; Enforcement is structural; Code is liability |
| 047 | [Spec layering: file-prefix layers in one generated CUE package](ADR-047-spec-package-layering.md) | Superseded by ADR-048 | CUE first; Meaning is single-sourced; Code is liability |
| 048 | [Contract type semantics: naming by role, representation-neutral concepts, and the primitive/concept layering](ADR-048-contract-type-semantics.md) | Accepted; superseded in part by ADR-044 | CUE first; Meaning is single-sourced; Enforcement is structural; Code is liability |
| 049 | [Type discipline at internal seams: grammar operations, wire projections, and boundary determination](ADR-049-type-discipline-internal-seams.md) | Accepted; amended by ADR-062 | CUE first; Meaning is single-sourced; Enforcement is structural; Code is liability |
| 050 | [Build-toolchain: the cue CLI as a go.mod tool dependency](ADR-050-cue-cli-as-go-tool-dependency.md) | Accepted | Code is liability; Meaning is single-sourced; CUE first |
| 051 | [Deploy is the sealing point -- a signed, SBOM'd subject over the deployed payload](ADR-051-deploy-as-sealing-point.md) | Accepted; amended by ADR-054, ADR-059 | Runtime is attested; Digest-pinned references; Reproducibility; Identity is asymmetric; Enforcement is structural; Code is liability |
| 052 | [Execution is completely lock-free](ADR-052-execution-is-completely-lock-free.md) | Accepted | Enforcement is structural; Code is liability; Peers are declared; Runtime is attested |
| 053 | [Trust-anchor validity is bound to an authenticated time](ADR-053-trust-anchor-validity-authenticated-time.md) | Accepted | Runtime is attested; Enforcement is structural; Observation over declaration |
| 054 | [The kubernetes deploy is a control-plane API act](ADR-054-kubernetes-deploy-via-cluster-api.md) | Accepted; amended by ADR-058 | Runtime is attested; Identity is asymmetric; Peers are declared; Enforcement is structural; Code is liability |
| 055 | [The hardened endpoint is the development premise](ADR-055-hardened-endpoint-development-premise.md) | Accepted; amended by ADR-057 | Restricted by default; Digest-pinned references; Reproducibility; No shell; No exec; Enforcement is structural; Code is liability |
| 056 | [The TLS trust anchor is an inline certificate](ADR-056-tls-trust-anchor-as-inline-certificate.md) | Accepted | Reproducibility; External references are digest-pinned; Peers are declared; Runtime is attested; Observation over declaration; Restricted by default; Enforcement is structural; Code is liability |
| 057 | [A release is two signatures -- reproducible provenance and an authorizing verified identity](ADR-057-release-authorization-two-signatures.md) | Accepted; amended by ADR-059, ADR-060 | Identity is asymmetric; Runtime is attested; Observation over declaration; Enforcement is structural; Digest-pinned references; Reproducibility; Restricted by default; Code is liability; Meaning is single-sourced; No shell; No exec; No root |
| 058 | [The registry client identity is a workload-identity token, declared apart from server trust](ADR-058-registry-client-identity-workload-token.md) | Accepted | Identity is asymmetric; Secrets are typed; Peers are declared; No exec; Observation over declaration; Enforcement is structural; Restricted by default; Code is liability |
| 059 | [Every published SBOM is named by the sealed provenance, and the image SBOM is a signed statement of its own](ADR-059-sbom-sealed-digest-and-signed-statement.md) | Accepted; amended by ADR-060 | Runtime is attested; Digest-pinned references; Reproducibility; Observation over declaration; Enforcement is structural; Meaning is single-sourced; CUE first; Code is liability |
| 060 | [The version of strike is a constant of its source, set by one commit per release](ADR-060-version-as-constant-of-the-source.md) | Accepted | Reproducibility; Runtime is attested; No shell; No exec; CUE first; Code is liability; Enforcement is structural |
| 061 | [Decision records argue the options they reject, and every claim is kept in a ledger](ADR-061-decision-records-and-claims-ledger.md) | Accepted | Enforcement is structural; Meaning is single-sourced; Observation over declaration; CUE first; Reproducibility; Code is liability |
| 062 | [A lane can only narrow the fixed, tiered set of SSH and TLS algorithms strike offers](ADR-062-ssh-and-tls-algorithm-policy.md) | Accepted | Restricted by default; Peers are declared; Enforcement is structural; Meaning is single-sourced; CUE first; Code is liability |

## By principle

This view shows which ADRs concretize each design principle. Most
ADRs touch more than one principle, so entries appear under multiple
headings.

### Code is liability

ADR-001, ADR-002, ADR-004, ADR-005, ADR-006, ADR-008, ADR-010,
ADR-011, ADR-013, ADR-014, ADR-015, ADR-016, ADR-017, ADR-018,
ADR-019, ADR-020, ADR-021, ADR-023, ADR-024, ADR-025, ADR-026, ADR-027,
ADR-028, ADR-029, ADR-030, ADR-031, ADR-032, ADR-033, ADR-034, ADR-035,
ADR-036, ADR-037, ADR-038, ADR-039, ADR-040, ADR-041, ADR-042, ADR-043,
ADR-044, ADR-045, ADR-046, ADR-047, ADR-048, ADR-049, ADR-051, ADR-052,
ADR-054, ADR-055, ADR-056, ADR-057, ADR-058, ADR-059, ADR-060, ADR-061, ADR-062.

### No shell

ADR-001, ADR-002, ADR-009, ADR-038, ADR-055, ADR-057, ADR-060.

### No exec

ADR-001, ADR-003, ADR-040, ADR-055, ADR-057, ADR-058, ADR-060.

### No root

ADR-003, ADR-005, ADR-020, ADR-022, ADR-024, ADR-025, ADR-028,
ADR-031, ADR-033, ADR-057.

### CUE first

ADR-004, ADR-010, ADR-015, ADR-017, ADR-022, ADR-027, ADR-035, ADR-039,
ADR-041, ADR-042, ADR-047, ADR-048, ADR-049, ADR-059, ADR-060, ADR-061, ADR-062.

### Secrets are typed

ADR-006, ADR-014, ADR-016, ADR-018, ADR-058.

### Runtime is attested

ADR-012, ADR-013, ADR-014, ADR-016, ADR-019, ADR-028, ADR-030,
ADR-033, ADR-037, ADR-038, ADR-040, ADR-041, ADR-042, ADR-043, ADR-045,
ADR-051, ADR-052, ADR-053, ADR-054, ADR-056, ADR-057, ADR-059, ADR-060.

### Peers are declared

ADR-005, ADR-007, ADR-022, ADR-024, ADR-025, ADR-028, ADR-029,
ADR-031, ADR-032, ADR-033, ADR-038, ADR-040, ADR-052, ADR-054, ADR-056, ADR-058, ADR-062.

### Identity is asymmetric

ADR-007, ADR-008, ADR-012, ADR-013, ADR-019, ADR-022, ADR-024,
ADR-025, ADR-028, ADR-029, ADR-030, ADR-033, ADR-037, ADR-038, ADR-040,
ADR-041, ADR-051, ADR-054, ADR-057, ADR-058.

### External references are digest-pinned

ADR-008, ADR-009, ADR-011, ADR-012, ADR-013, ADR-016, ADR-017,
ADR-018, ADR-019, ADR-020, ADR-021, ADR-026, ADR-027, ADR-029,
ADR-030, ADR-031, ADR-034, ADR-035, ADR-036, ADR-038, ADR-040, ADR-041, ADR-043, ADR-045, ADR-046, ADR-051, ADR-055, ADR-056, ADR-057, ADR-059.

### Reproducibility is enforced, not hoped for

ADR-009, ADR-010, ADR-011, ADR-015, ADR-016, ADR-017, ADR-026, ADR-027,
ADR-031, ADR-034, ADR-035, ADR-036, ADR-037, ADR-039, ADR-040, ADR-046,
ADR-051, ADR-055, ADR-056, ADR-057, ADR-059, ADR-060, ADR-061.

### Containers are the only storage

ADR-026, ADR-035, ADR-036, ADR-046.

### Restricted by default, relaxed only with reason

ADR-032, ADR-034, ADR-055, ADR-056, ADR-057, ADR-058, ADR-062.

### Enforcement is structural, not discretionary

ADR-005, ADR-006, ADR-022, ADR-024, ADR-025, ADR-028, ADR-029,
ADR-031, ADR-033, ADR-034, ADR-035, ADR-036, ADR-037, ADR-038, ADR-041, ADR-043,
ADR-044, ADR-045, ADR-046, ADR-048, ADR-049, ADR-051, ADR-052, ADR-053,
ADR-054, ADR-055, ADR-056, ADR-057, ADR-058, ADR-059, ADR-060, ADR-061, ADR-062.

### Meaning is single-sourced

ADR-044, ADR-047, ADR-048, ADR-049, ADR-057, ADR-059, ADR-061, ADR-062.

### Observation over declaration

ADR-028, ADR-030, ADR-037, ADR-039, ADR-041, ADR-053, ADR-056, ADR-057, ADR-058, ADR-059, ADR-061.

## Format

The format is decided in
[ADR-061](ADR-061-decision-records-and-claims-ledger.md); this section
restates it.

Every record from ADR-061 on has these sections, in this order:

- **Status**: the date, the commit the record was drafted against, and
  one of `Proposed`, `Accepted`, `Rejected` or `Superseded by
  ADR-NNN`. `Accepted` may carry the revision qualifiers
  `Accepted; superseded in part by ADR-NNN` and `Accepted; amended by
  ADR-NNN`; a qualifier names every revising record, and the substance
  of each revision lives only in the note on the record. A `Proposed`
  record is a draft and may be edited; its first transition to
  `Accepted` makes it append-only.
- **Context**: the situation and forces that prompted the decision.
- **Decision Drivers**: the criteria, numbered DR1 to DRn.
- **Considered Options**: at least two options, numbered O1 to On, the
  chosen ones included. An option not chosen ends with "Rejected
  because" and cites at least one driver; every driver is cited.
- **Decision**: numbered commitments D1 to Dn, each naming the option
  it chooses and the drivers it serves.
- **Assumptions**: numbered A1 to An, or "None."
- **Consequences**: what the decision implies, negative consequences
  included.
- **Confirmation**: the claims the record makes, by claim id in the
  ledger (`contract/claims`).
- **Revisit when**: at least one observable condition that reopens the
  decision.
- **Principles**: cross-reference to `DESIGN-PRINCIPLES.md`.

A section of sources may follow Principles. Records ADR-001 to ADR-060
keep the format they were written in.

A blind spot found in an existing record is recorded in a dated
amendment titled "Considered Options (retrospective)". It changes no
decision text and makes no decision.

A record carries at most five revising amendments; a retrospective
amendment does not count. The revision that would add a sixth is a
successor in the format above that supersedes the record in full and
maps every old decision and amendment to its own decisions.

`lintdoc` checks the format of every record from ADR-061 on and the
amendment count of every record not superseded in full.
