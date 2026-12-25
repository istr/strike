# Spec Package Layering -- Structural Reference

Structural reference for the CUE contract under `contract/`: the package layout,
each package's role, and the dependency direction the layout enforces. The
rationale -- why the contract is partitioned this way -- lives in the ADRs cited
inline: `docs/ADR-047-spec-package-layering.md` (the package split),
`docs/ADR-044-tier-assignment-criterion.md` (the inward-only tier model), and
`docs/ADR-048-contract-type-semantics.md` (the concept tier and the
define/specify type semantics).

## Layout

The contract is one CUE package per directory under `contract/`. The runtime
embeds the whole tree (`contract/embed.go`) and `internal/schema` presents it as
a CUE module, loading each package natively via `cue/load`.

```
contract/
  primitive/    package primitive    irreducible scalar vocabulary
  endpoint/     package endpoint     host/address, TLS trust, HTTPS + engine identity
  output/       package output       runtime output handles
  provenance/   package provenance   source-fetch provenance records
  record/       package record       artifact and SBOM provenance records
  lane/         package lane         operator-authored input wire format
  attest/       package attest       deploy attestation contract + published predicates
  trustlayers/  package trustlayers  trust-layer classification map (governance)
  claims/       package claims       claims ledger (governance)
  crossval/     package crossval     cross-validation vector schema
  embed.go                           //go:embed of the package tree
```

## Package roles and dependency direction

The contract packages depend inward only. Each sits in one of four tiers --
primitive, concept, wire, vector, from the inside out -- and imports only from
a strictly lower tier, never from its own or a higher one (ADR-048, amendment
of 2026-11-14). The primitive tier is `primitive`; the concept tier is
`endpoint`, `output`, `provenance`, `record`; the wire tier is `lane`,
`attest`, `trustlayers`, `claims`; the vector tier is `crossval`. Cross-package
`import` statements make the direction explicit in the CUE,
`go tool lintcue -contract` checks every import against the declared tiers in
`make lint`, and go-arch-lint enforces the Go projection of the same DAG
(`.go-arch-lint.yml`). Two imports come from outside the contract, for the field
forms: the standard package `struct` (ADR-049, amendment of 2026-11-20) and the
standard package `list` (ADR-062, amendment of 2026-12-25).

- **primitive** -- the leaf vocabulary: content-addressed digests, identifiers,
  hashes, and the other irreducible scalar constraints. Depends on nothing.
- **concept tier** -- `endpoint`, `output`, `provenance`, `record`: composed
  value types that each depend only on `primitive`. The names are destuttered
  against their package (`endpoint.#Address`, `output.#Handle`,
  `provenance.#Git`, `record.#Artifact`), so a qualified call site reads without
  repetition.
- **lane** -- the operator-authored input wire format: the `#Lane` tree, whose
  step and capture peers are `endpoint.#Endpoint` declarations, and the
  trust-root replica. It composes primitive and concept types.
- **attest** -- the deploy attestation contract: the internal collect-model
  (`#Attestation`), the published in-toto / SLSA predicates, and the sigstore
  `#Bundle`. It composes concept and primitive types only, as ADR-048 states.
- **trustlayers** -- the trust-layer classification map, exported as JSON data
  rather than projected into Go. It imports `record`, which single-sources the
  trust-layer vocabulary.
- **claims** -- the claims ledger (ADR-061): every claim strike makes about
  itself, with its evidence or the items that establish it. Governance data
  like `trustlayers`, read by the gates only: `go tool lintcue -contract`
  checks it, and `go tool lintdoc` checks the names, the markers and the
  states of its claims. It imports no contract package.
- **crossval** -- the cross-validation vector schema. It imports lane,
  endpoint and primitive, so that a vector's structured inputs are constrained
  by the same definitions the boundary under test consumes rather than by an
  open shape.

## Generated vs hand-written Go

`make generate` runs `cue exp gengotypes` over `primitive`, `endpoint`,
`output`, `provenance`, `record`, `lane`, and `attest`. Every package but
`attest` lands in `internal/<pkg>/<pkg>.gen.go`; `attest` lands in
`internal/deploy/attest.gen.go` as `package deploy`, because its Go home is
the hand-written deploy package. All of them are gitignored and never
hand-edited. The `@go` annotations in those packages name the Go field and type
for each definition.

`trustlayers`, `claims` and `crossval` are not generated and project into no Go
types: `trustlayers` is exported as JSON data (`contract/trust-layers.json`),
`claims` is neither exported nor embedded, and `crossval` is embedded for
runtime validation of the cross-validation vectors.

Hand-written Go sits beside the generated types wherever a disjunction is
annotated `@go(-)`. gengotypes emits the concrete arms but no Go interface and
no dispatching `UnmarshalJSON`, so that sum-type machinery is written by hand
in the consuming package -- `output.#Handle`, `provenance.#Record`,
`endpoint.#Endpoint`, `endpoint.#Engine`, `lane.#DeployMethod`, and
`attest.#ObservedIdentity`.

## One CUE package per directory

`cue exp gengotypes` maps one CUE package to exactly one Go package, and an
`import` statement makes a file's `@go()` target be ignored. So each generated
contract package is its own directory and its own Go package; there is no
merged, multi-package directory. The separation also gives CUE a native, acyclic
import DAG across the contract, which is the cross-package half of the
inward-only dependency rule.

## Exported contract

For consumers without a CUE runtime, `make generate` exports JSON Schema --
`contract/lane.schema.json` (lane input) and `contract/attestation.schema.json`
(deploy attestation), plus `contract/trust-layers.json`. These are the
cross-implementation contract a secondary verifier builds against.
