# ADR-017: Cross-Validation Through Golden Vectors and JSON Schema Export

> **Amended by [ADR-043](ADR-043-retire-keyed-image-signing-and-rekor-v1.md):**
> the `SignManifest` and `SignAttestation` boundaries and their crossval
> vectors are retired with keyed image signing. The covered boundaries are now
> `AssembleImage`, `SpecHash`, `ValidateAttestation`, `StateDigest`, and
> `RenderKnownHosts`; the parametrized-key-material note below describes how a
> signing vector would be handled, not a current one.

> **Amended by [ADR-062](ADR-062-ssh-and-tls-algorithm-policy.md):**
> the front holds one synthetic host key per host key type, so the vector
> input `front_key` of `RenderKnownHosts` is a list, and the output has one
> line per host and key.

## Status

Accepted.

## Context

ADR-004 established CUE as the single source of truth for data
contracts. CUE produces Go types for the primary implementation and
JSON Schema for external consumers. What it does not produce is
*evidence* that an external consumer's interpretation matches
strike's. A second implementation -- a Rust verifier, a policy
engine, an audit tool -- can claim to validate strike attestations,
but without a shared reference, "claim to validate" and "validate
the same things strike validates" are different statements.

The gap is not theoretical. JSON Schema does not capture every
constraint a CUE definition expresses; cross-implementation
disagreements about edge cases (empty fields, null vs absent,
ordering of map keys) emerge in practice. A schema-only contract
also says nothing about *operations* that are not pure validation:
hashing the spec to compute a cache key, signing a payload to
produce a DSSE envelope, assembling an OCI image deterministically
from a base and a layer set. These are byte-level operations whose
correctness is observable but whose specification is hard to write
in pure schema form.

The standard remedy in cryptographic interoperability is
*test vectors*: small, self-contained fixtures of (input, expected
output) pairs that any implementation must reproduce byte-for-byte.
NIST publishes them for cryptographic primitives. The TUF spec
publishes them for client implementations. They are the bridge
between specification text and conformance.

## Decision

strike maintains two cross-implementation contracts side by side:

- **JSON Schema export.** `make specs` exports CUE definitions to
  `specs/lane.schema.json` and `specs/attestation.schema.json`. A
  consumer with a JSON Schema validator (and no CUE runtime) reads
  these and validates strike outputs.
- **Golden test vectors.** `test/crossval/` contains JSON files,
  organized by *boundary* (the operation being tested), with three
  fields each: `boundary`, `inputs`, `expected`. The Go primary
  implementation produces them with `go test -run Golden -update`;
  any second implementation must reproduce them byte-for-byte.

Four boundaries are covered as of this ADR:

- `AssembleImage`: OCI image assembly (base + layer set produces a
  manifest digest).
- `SpecHash`: step-spec hashing for cache keys (args + env + input
  hashes produces a SHA-256 digest).
- `SignManifest` and `SignAttestation`: cosign-compatible signing
  (key + payload produces a signature whose payload is byte-for-byte
  reproducible).
- `ValidateAttestation`: schema validation of attestation JSON
  against the embedded CUE schema.

Vectors live in `test/crossval/<boundary>/<case>.json`, not
`testdata/`, because they are language-independent specification
fixtures consumed by both the Go test suite and any future
secondary implementation. The `testdata/` convention applies only
to fixtures that are part of a single Go package's test scope; the
crossval fixtures cross that boundary.

The `expected` field is regenerated from the Go implementation. If
a second implementation disagrees with a vector, the discrepancy is
a bug in one implementation; resolving it produces a more precise
specification (either the CUE schema, the Go code, or the second
implementation changes), and the vector is updated accordingly.
The vectors are therefore not frozen ground truth -- they are the
working agreement between implementations.

Cryptographic test material in vectors is *parametrized*, not
embedded. A `SignManifest` vector references a `key_pem` field
that is injected at test time from an ephemeral key (per ADR-018).
The `expected.verify.public_key_der_base64` field is derived from
the same ephemeral key. The vector itself contains no private key
material.

## Consequences

- A Rust verifier can be built against `specs/*.schema.json` for
  validation logic and `test/crossval/*` for byte-level operation
  conformance, without reading Go code.
- The CUE schema, the JSON Schema export, and the golden vectors
  must remain consistent. CI runs `make specs && make golden &&
  go test ./...`; any disagreement between layers fails the build.
- Adding a new boundary is a deliberate two-step process: define
  the vector schema in `specs/crossval.cue` (so vectors are
  themselves CUE-validated), then add cases under
  `test/crossval/<boundary>/`. The golden generator emits the
  expected fields; the operator reviews the diff before commit.
- The schema-export path (CUE -> JSON Schema) is lossy for some
  CUE features (disjunctions over types, validation expressions
  that JSON Schema cannot represent). Vectors close this gap by
  fixing concrete examples; where vectors and schema disagree on
  what is valid, the operator picks the canonical answer and one
  of the two is corrected.
- The contract is *executable*, not narrative. Documentation of
  strike's data model can become stale; vectors that fail are
  caught by CI on the next run.

## Principles

- CUE first (schema is the source; vectors are the conformance
  evidence)
- Reproducibility is enforced (vectors test byte-equality, not
  semantic equivalence)
- Code is liability (vectors are JSON files, not a custom test
  harness)
- External references are digest-pinned (vector inputs use
  content-addressed digests; vector outputs are deterministic
  hashes)

## Amendment -- inputs are complete, expectations are qualified (item-0056)

Two of the five boundaries did not hold the property this ADR claims for all
of them.

`AssembleImage` named its base image with the sentinel `"oci:empty"`, which
resolves only inside go-containerregistry. The base is now stated in wire
terms -- manifest and config media types, the byte-exact config blob, an
explicit empty layer set -- and the runner verifies the base it constructs
against that description before assembling.

`RenderKnownHosts` renders the front's synthetic host key on every line
(ADR-038 D5), and that key was not a vector input at all, so the rendered
bytes were undefined. It is now declared as `inputs.front_key`, and the
comparison is byte-exact rather than shape-only.

The stronger consequence is that byte-equality is not available at every
boundary. `AssembleImage` produces a manifest whose layer descriptor covers a
gzip-compressed blob; DEFLATE output is not specified by compression level, so
the manifest digest is a property of the encoder rather than of the boundary
(ADR-046). Its vector therefore splits: `expected` carries the layer diff-ids
and the byte-exact assembled config blob and is normative for every
implementation, while `go_ggcr_reference` carries the manifest and config
digests and is explicitly not. The reproducibility principle below is read
accordingly: vectors test byte-equality of everything an independent
implementation can produce, and name the rest.

The other three boundaries were audited against their consumers and need no
qualification: `SpecHash` reads only `Args` and `Env` from the step and is
otherwise a sha256 chain over strings, `StateDigest` a sha256 over
length-prefixed fields, `ValidateAttestation` schema unification.

Key material in vectors follows the fake-digest convention already used here:
form exact, content visibly synthetic. The ssh host keys are 68-character
ssh-ed25519 wire blobs whose 32-byte body is one repeated ASCII character.

## Amendment 2026-11-20 -- strike completes its JSON Schema export (ADR-049)

The Decision makes the JSON Schema export one of the two contracts a
second implementation builds against, and Consequences accept that the
export is lossy for some CUE features, with the vectors closing the gap.
One loss is not accepted. Rule (6) of
[ADR-049](ADR-049-type-discipline-internal-seams.md), as amended on
2026-11-20, makes a map field and a struct field whose fields are all
optional non-empty through `struct.MinFields`, and `cue export --out
jsonschema` drops that validator. The exported schemas would accept the
empty map and the empty struct that the CUE validator rejects, and a
verifier built against them would accept a lane that strike rejects.
JSON Schema represents the constraint as `minProperties`, so the export
is completed rather than left to the vectors, and it does not wait for an
upstream change.

A strike tool post-processes the two exported schemas in the same
`go generate ./contract` run, directly after the export. For every field
whose CUE value carries `struct.MinFields(N)` it writes `minProperties: N`
at the field's place in the schema, beside the `$ref` where the field
refers to a definition. A site it cannot place fails the generation. The
tool is part of the CUE codegen, as the enum generator is.

**Supersedes, in Consequences:** "The schema-export path (CUE -> JSON
Schema) is lossy for some CUE features" is read as: "The schema-export
path (CUE -> JSON Schema) is lossy for some CUE features; where JSON
Schema can represent a constraint the export drops, strike completes the
export".

## Amendment 2026-11-22 -- the export of an embedding is not satisfiable

`cue export --out jsonschema` writes a definition that embeds another
definition as an object closed with `additionalProperties: false`,
holding its own properties and a `$ref` to the embedded definition,
which is closed in turn. Measured on 2026-11-22 for `endpoint.#TLS`
embedding `endpoint.#ServerTLS`: the outer object holds the type, and
`#ServerTLS` requires host and trust. `additionalProperties` reads only
the properties of its own schema object (JSON Schema 2020-12, section
10.3.2.3), so the outer object rejects host and trust and `#ServerTLS`
rejects the type. No instance satisfies the exported definition, and a
verifier built against the export rejects every value of it.

This is a defect of the export, not a rule for the contract. Until it is
repaired, in the post-processing of the amendment of 2026-11-20 or in how
the definitions are written:

- `endpoint.#TLS` restates the fields of `endpoint.#ServerTLS` instead of
  embedding it;
- `#EngineTLS` and `#EngineMTLS` embed `#EngineServerTLS` and are
  exported in the same form.

## Amendment 2026-11-28 -- a vector writes no empty value

The vectors and their schema hold rules (6) and (7) of the amendment of
2026-11-20 to [ADR-049](ADR-049-type-discipline-internal-seams.md): no
field holds an empty value, and a defined empty case is an absent field.
The earlier amendments stand unchanged but for the passage this one
supersedes.

- Every vector carries `boundary` and `description`, and `inputs` and
  `expected` where they hold a value. A block a case leaves empty is
  absent: the `StateDigest` vector without captures has no `inputs`, and
  its digest is the SHA-256 of the empty byte sequence; the
  `RenderKnownHosts` vector whose peer set holds no ssh peer has no
  `expected`, and its output is empty. A runner reads an absent block as
  the empty value and compares byte for byte as before, so a vector that
  leaves out `expected` while its boundary renders output fails.
- The `AssembleImage` base declares no layer set: the boundary is defined
  for a zero-layer base only, and a field that can only be empty is not
  declared. The runner checks that the base it constructs has no layers.
- The expectation of a `ValidateAttestation` vector is one of two
  definitions: `#AttestationValid`, `valid` true and nothing else, and
  `#AttestationInvalid`, `valid` false with a non-empty `error_contains`.

**Supersedes, in the decision above:** "with three fields each:
`boundary`, `inputs`, `expected`" is read as: "each with a `boundary` and
a `description`, and with `inputs` and `expected` where they hold a
value".

**Supersedes, in the amendment "inputs are complete, expectations are
qualified" above:** "an explicit empty layer set" is read as: "no layer
set, since the base has no layers".

## Amendment 2026-12-13 -- strike repairs the export where JSON Schema reads it otherwise than CUE

The amendment of 2026-11-22 records that the export of an embedding is not
satisfiable and leaves the repair open. Measured on 2026-12-11 with `cue
vet` as the reference, the defect is wider, and a second form of the
export reads otherwise than CUE as well:

- `cue export --out jsonschema` writes a field narrowed by conjunction,
  as `endpoint.#DoT` narrows its `trust` to the `rootca` mode of
  `#Certificate`, in the form it writes an embedding: an object closed
  over its own properties beside a `$ref` to the definition it narrows.
  The export of the lane rejected each measured lane that CUE accepts, at
  the resolver's trust anchor, and the export of the attestation rejected
  the valid engine identities of type `tls` and `mtls`.
- A map made only of pattern constraints is written as
  `patternProperties` without `additionalProperties`, which accepts every
  key the patterns do not match, where CUE rejects it. The `secrets` map
  of the lane is one.

The post-processing of the amendment of 2026-11-20 repairs both, in the
same `go generate ./contract` run, after it places the minima:

- An object that holds a `$ref` to a definition of the export beside its
  own `properties` or `additionalProperties` takes the properties and the
  required fields of that definition, repaired first; a property both
  declare becomes the `allOf` of the two schemas, and the `$ref` goes.
- An object that holds `patternProperties` and no `additionalProperties`
  is closed with `additionalProperties: false`.
- A `$ref` of that form that the merge cannot carry fails the
  generation: one outside the export, one that names no definition, and
  one that names a definition holding a keyword other than `$comment`,
  `additionalProperties`, `description`, `properties`, `required`,
  `title` and `type`, or a type other than `object`.

The repair is structural, and no JSON Schema validator joins the build.
Measured on 2026-12-12 on a candidate of the repair, the exports agree
with `cue vet` on the lane fixtures of the tests and on a set of
attestations built from the vectors.

**Supersedes, in the amendment of 2026-11-22:** "Until it is repaired, in
the post-processing of the amendment of 2026-11-20 or in how the
definitions are written:" is read as: "The post-processing repairs it
(amendment of 2026-12-13). Whether a definition that restates the fields
of another embeds it instead is a change of the contract, decided on its
own; until then:". The two points below it stand, and the export of
`#EngineTLS` and `#EngineMTLS` is repaired with the rest.
