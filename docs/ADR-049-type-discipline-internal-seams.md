# ADR-049: Type discipline at internal seams -- grammar operations, wire projections, and boundary determination

> **Amended by [ADR-062](ADR-062-ssh-and-tls-algorithm-policy.md):**
> the tier check admits the standard package `list` beside `struct`, and a
> list whose entries must differ carries `list.UniqueItems()`.

## Status

Accepted. Concretizes [ADR-048](ADR-048-contract-type-semantics.md): where
ADR-048 says a concept is representation-neutral and its wire forms are
projections, this ADR says where a projection is defined, what a grammar
operation returns, and when an internal signature stops being internal. Sharpens
the `type-conversion-ownership` clause of `docs/CODE-STYLE.md` from conversion
sites to signature design.

## Context

A dual type-safety audit ran the same survey over the same pinned tree through
two harnesses. Four clusters ended in disagreement, and in each case both lanes
were right about a different half of the question, because no rule existed to
cite. The disagreements were not about facts; they were about which fact
decides.

The adjudicated verdicts are recorded in
[docs/TYPE-SURVEY-RULEBOOK.md](TYPE-SURVEY-RULEBOOK.md), which owns the
classification rules and may be revised as the survey practice evolves. What
follows here are the four architectural rules those verdicts generalize to, plus
one contract-shape rule that a generator limitation forces. These are permanent.

## Decision

### (1) No contract type without wire existence

A value that enters the process from its environment and never serializes is not
a contract concern. It gets exactly one owning parser at its point of entry, and
every consumer downstream receives the parsed result. A second inspection of the
same raw input -- a second prefix test, a second split, a second reconstruction
of a form the first inspection already knew -- is a defect of the parser's
absence, not evidence that a type is missing.

The corollary is that a missing type and an unowned parse are different findings
with different remedies. When the target forms are already modelled, only the
discrimination between them is unmodelled, and the remedy is a parser, not a
definition in `contract/`.

### (2) Wire projections belong to the defining package

A method that converts a concept value into a foreign grammar -- a packed
authority, a URL, a `known_hosts` host field -- is defined in the package that
defines the concept. That a projection produces a grammar the package's other
projections do not produce is the reason it is its own method, not a reason to
site it elsewhere.

A projection written outside the owning package necessarily performs named-type
conversions on the concept's fields at a distance. The `linttypeconv` allowance
for named assignments makes that pass the linter; it does not make it correct.

### (3) A grammar operation returns its grammar

A method whose result is still a member of its receiver's grammar returns the
receiver's type. Cleaning an absolute canonical path yields an absolute
canonical path; taking its directory yields one; testing containment takes one.
Returning `string` from such a method is an unapplied type at the definition
site, and it propagates: every caller is forced into string handling, and the
predicate the method should have owned is re-implemented once per consumer.

`String()` is the single named exception, because `fmt.Stringer` is a foreign
interface and the value it produces is a message, not program state.

The discriminator against rule (2) is the grammar, not the direction: an
operation stays inside the type's grammar, a projection leaves it. Both are owned
by the defining package.

### (4) The boundary is the foreign call, not its shape

A strike-internal function is a boundary only when it is itself the call into
foreign code. Resemblance to a foreign idiom confers no boundary status. A
wrapper whose parameter imitates the shape its callee will eventually need,
while its sibling in the same package takes the typed value, is an unapplied
type; the boundary is one frame deeper, at the foreign call, where the
projection belongs by rule (2).

### (5) String disjunctions in the contract are named definitions

Every string disjunction in `contract/` is a named definition
(`#Name: "a" | "b"`), referenced by the fields that carry it. An inline
disjunction in a struct field is not permitted.

The reason is mechanical: `tools/genenums` recovers a disjunction's values as
Go constants through the public CUE API, and it can only find them under a named
definition. An inline disjunction generates a bare `string` field whose admissible
values exist nowhere in Go, so no switch over it can be checked for
exhaustiveness.

A struct union whose arms each carry a single concrete discriminator literal
(`#EngineUnix: {type: "unix"}`) is structurally different: the disjunction is
over the arms, not over the field. Rule (5) does not reach it.

## Consequences

The tree violates rules (1) through (5) at the sites the audit found. This ADR
lands ahead of the remediation, deliberately: the rules gate the design of the
fixes. Each violation carries its owner.

- Rule (1): the engine address is scheme-inspected three times
  (`internal/container`). Owner: item-0086.
- Rule (2): the `known_hosts` host projection lives in `internal/executor`
  while the concept lives in `internal/endpoint`. Owner: item-0087.
- Rule (3): three path grammar methods return `string`, three more are dead, and
  the containment predicate exists twice. Owner: item-0079.
- Rule (4): `transport.DialTCP` takes a packed string while `transport.DialVerified`,
  its sibling, takes the concept. Owner: item-0088.
- Rule (5): five inline string disjunctions remain in `contract/`. Owner: item-0090.

Rule (5) does not by itself make a discriminator usable outside its package:
`genenums` emits unexported constants. Whether that visibility is correct is an
open question with its own owner, item-0091. Until it is settled, a consumer
outside the defining package switches on the field's named type without named
constants.

Rule (2) applied to the observed engine identity exposes a hand-written mirror
of a generated union (`container.ConnectionInfo`). Collapsing it is item-0092.

## Principles

- **CUE first** -- rule (5) keeps the contract the single source of the value
  vocabulary by making every disjunction reachable to the generator; rule (1)
  keeps values that were never contract values out of it.
- **Meaning is single-sourced** -- rules (2) and (3) give every grammar exactly
  one home: the package that defines the type owns both the operations that stay
  inside its grammar and the projections that leave it.
- **Enforcement is structural** -- rule (4) replaces a judgement ("is this a
  boundary?") with an observation ("is this the foreign call?"), and rule (3)
  makes the containment predicate a property of the type rather than a
  convention each caller re-derives.
- **Code is liability** -- the rules delete more than they add: three dead path
  methods, two duplicate containment predicates, two redundant scheme
  inspections, one packed-string round trip.

## Amendment 2026-08-31 -- rule (4)'s worked site is renamed and closed

The rule (4) entry in Consequences names `transport.DialTCP` and
`transport.DialVerified`. Neither exists now. item-0088 retyped `DialTCP`
from a packed string to `netip.AddrPort`, closing the entry as written;
item-0130 then replaced `DialVerified` with `transport.DialResolved` and
unexported `DialTCP` into it, so the resolved destination and the
verification name are two parameters of one function and the foreign call,
`net.Dialer.DialContext`, sits one frame deeper.

Rule (4) itself is unaffected. The conversion is still owned at the foreign
call rather than at a judged boundary; `DialResolved` is where that call now
sits. The entry records where the tree stood when this ADR was written.

## Amendment 2026-11-01 -- generated enum constants are exported and named directly

Consequences left the visibility of the constants `genenums` emits open,
owned by item-0091. item-0091 settled it in `0f1e5a3` (2026-07-12) without
recording the outcome here: `genenums` emits exported constants, named
`<Type><Value>` (`CertificateModeLeaf`), and a consumer in any package names
them directly. The `exhaustive` linter checks every switch over such a type,
so a value added in CUE forces a case in Go. A discriminator of a
hand-written `@go(-)` union may carry a named type of its own definition and
use the same constants (`EngineType`, `CarriageType`).

This supersedes the earlier policy of the type-safety decision forks of
2026-07-09: unexported constants reached only through a method of the
owning package, and discriminators left as literals. The one method of that
form, `primitive.FileArtifactType.IsFile`, is removed in the same change;
its two callers compare with `primitive.FileArtifactTypeFile`.

## Amendment 2026-11-14 -- (6) a required collection is non-empty

This amendment adds rule (6) to the Decision. Rules (1) through (5) and the
earlier amendments stand unchanged.

### (6) A required collection is non-empty

In CUE an open list (`[...T]`) and a struct made only of pattern constraints
(`{[K]: V}`) carry an implicit empty default. A regular field of either form
reads as required, but validation never requires it: a value that omits the
field validates, the exported JSON Schema leaves it out of `required`, and the
omission surfaces at run time, if at all. Inside a definition, therefore:

- a list field is either optional (`field?: [...T]`) or non-empty
  (`field: [T, ...T]`);
- a map field made only of pattern constraints is optional
  (`field?: {[K]: V}`);
- neither carries the required marker `!`, which accepts an empty list as
  present.

The rule reaches every field inside a definition, nested ones included. A
field outside a definition carries data, not schema -- the trust-layer
classification declares the pattern and the entries of each of its maps in two
declarations -- and the rule does not reach it. The value of a pattern
constraint (`[K]: [...T]`) is the type of each entry, not a field, and is not
reached either.

With the rule, the schema carries the protection a runtime guard would
otherwise repeat, and code after parsing keeps no guard for a shape the schema
rejects. `go tool lintcue -contract` mechanizes the rule as
`required-collection`.

Applied when the rule lands: the capture command, the SSH host keys, the four
lists of the inline trust root, and the certificate chain of a trust-root
authority are non-empty; the step's args, env, inputs and secrets, the pack
spec's files, a capture set's captures, the lane's secrets and a step result's
outputs are optional. The cross-validation vectors follow the boundaries they
check and make all of theirs optional, since each has a defined empty case.
`contract/attest` is frozen for the beta line, so each of its nine sites
changes only as a ratified freeze event; until then each is a deferral the
lint names field by field, and a deferral that no longer matches a field is a
finding of its own.

## Amendment 2026-11-14 -- rule (6) reaches the fields of a pattern's entries

Rule (6) says that the value of a pattern constraint is not reached. The
sentence concerns the value itself, the type of each entry: in `[K]: [...T]`
the open list is not a field and carries no default of its own. When the value
is a struct, its fields are fields of every entry, and rule (6) reaches them as
it reaches any field inside a definition: in `m?: {[string]: {x: [...T]}}`, `x`
is a required open list. Every other clause of rule (6) stands unchanged.

## Amendment 2026-11-20 -- (6) and (7): no field holds an empty value, and one statement has one form

This amendment generalizes rule (6) of the amendment of 2026-11-14, adds
rule (7) and sharpens rule (1) for the values it governs. Rules (2)
through (5) and the earlier amendments stand unchanged.

Rule (6) closed one half of a confusion and left the other. A required
collection had to be non-empty, but an optional one could still be empty,
so "nothing" kept two forms: an absent field and an empty one. A string
field accepted the empty string beside its absence, and the value of a
pattern constraint was not reached at all. Each such pair leaves a reader
of the wire to guess what an empty value was meant to say.

### (6) No field holds an empty value

A field is a named member of a struct, whether declared or matched by a
pattern: a key of a map is a field. A list element is not a field. Inside
a definition:

- no field holds the empty string, `null`, the empty list or the empty
  struct;
- a required field holds a non-empty value, and an optional field is
  either absent or holds a non-empty value.

The rule reaches every field at every depth, the entries of a pattern
included: in `env?: {[string]: string}` the key `FOO` of `{FOO: ""}` is a
field that holds the empty string, and the value is invalid. A variable
that must be empty is not declared. A list element is free within its
type: `["", ""]` is a non-empty list.

The rule judges the value as the author writes it, not the value that
evaluation produces once defaults are filled in: no author can write the
evaluated value. Rule (7) closes the one place where the two differ.

Each admissible choice has exactly one form, whether the field is
required or optional (`?`):

| Kind | Form |
|---|---|
| string | `string & !=""`, or a grammar that excludes the empty string |
| list | `[T, ...T]` |
| map made only of pattern constraints | `{[K]: V} & struct.MinFields(1)` |
| struct whose fields are all optional | `#T & struct.MinFields(1)` at the field that uses it |

`struct.MinFields` stands at the field, never in the definition of the
struct: there it makes the generated Go type `any` and drops the
closedness of the exported schema. A field that carries it names its Go
type explicitly, `@go(Name,type=map[K]V)` for a map and
`@go(Name,type=*T)` for an optional struct; `optional=nillable` combined
with `type=` drops the pointer. The required marker `!` is no form of
non-emptiness: it accepts an empty list as present.

### (7) One statement, one form

Every statement a value makes has exactly one form, and the validator
rejects every other form.

- **A field with a default** is a regular field whose default arm is
  explicit and whose type follows the default: `forceRun: *false | bool`.
  An optional field never carries a default, and no default is resolved
  in Go behind an optional field. In an input such a field has three
  forms, and they are three statements: omitted, the default applies;
  the default written, the value is pinned against a later change of the
  default; any other value. This is the form the amendment of 2026-09-06
  to [ADR-056](ADR-056-tls-trust-anchor-as-inline-certificate.md) chose
  for the certificate mode.
- **No struct-valued field accepts `{}`.** Written `{}`, a struct whose
  fields are all optional, or whose fields evaluate without input, would
  be empty as written and non-empty as evaluated, and rule (6) could not
  be kept in a form the validator checks. A struct whose fields are all
  optional therefore carries `struct.MinFields(1)` where it is used. That
  validator counts the evaluated fields, defaults and constants included,
  so a struct with a defaulted or a constant field holds at least one
  field the instance must write. A field typed with a union of named
  definitions already rejects `{}`.
- **A discriminator is written.** A field typed with a discriminator
  vocabulary -- the deploy method, carriage, engine and credential types
  -- carries the required marker, as in `type!: "registry"`, in the arm
  of a union and in a single struct that seeds a later union alike. A
  constant that discriminates nothing stays without the marker and
  follows the rule for a field with a default.
- **A grammar with an implied default writes it implied.** An authority
  or URL never spells out the default port of its scheme. `#Address`, the
  Go projection of that grammar, keeps its port optional: there, absence
  is the one form of the default port, not a default resolved behind a
  field of an input.

### What the rules do not reach

Two values of type `_` stand for content the contract does not own. They
are exempt by this closed list:

- the open remainder (`...`) of `#CycloneDXDocument`, the predicate of
  the SBOM statement of
  [ADR-059](ADR-059-sbom-sealed-digest-and-signed-statement.md), whose
  content the CycloneDX specification governs;
- `#AttestationVector.inputs.attestation`, the input of a
  cross-validation vector, which must also carry invalid attestations to
  show that they are rejected.

Any other value of type `_` is a defect.

### (1), sharpened: an entry parser rejects a set but empty value

The owning parser of rule (1) holds the input it parses to rule (6). A
value that is set but empty -- an environment variable set to the empty
string, an empty flag value, an empty secret source -- is malformed and
is rejected with the name of its source. A value that must be absent is
left unset.

### Mechanization and application

The contract mode of `go tool lintcue` checks rules (6) and (7) by
evaluation, not by syntax: every field of every definition, the entries
of a pattern included, is unified with each of the four empty values, and
a value the validator accepts is a finding. This replaces the syntactic
check of the amendment of 2026-11-14. A union is not entered: each of its
arms must be a named definition and is checked as one, and the field
that uses the union is checked like any other field. The tier check
admits one import from outside the contract, the standard package
`struct`. A site that does not yet hold the rules is a deferral the lint
names field by field, and a deferral that no longer matches a field is a
finding of its own.

Applied when the rules land, beyond the forms above: the lane's timeout
is a field of the lane with the default `"10m"`, and the separate block
of lane defaults and its fallback in Go go; the state recording of a
deploy is optional, absent meaning no recording, its pre-state and
post-state are optional, and a capture set that is present holds at
least one capture; the port of the DoT resolver is a field with the
default 853. `contract/attest` is frozen for the beta line: its sites
change only as a ratified freeze event, and until then each is a
deferral. A narrowing in a package that `contract/attest` imports reaches
the attest wire as well and is a freeze event of its own.

**Supersedes, in rule (6) of the amendment of 2026-11-14:** "a list field
is either optional (`field?: [...T]`) or non-empty (`field: [T, ...T]`)"
is read as: "a list field is non-empty (`[T, ...T]`), optional or not";
"a map field made only of pattern constraints is optional
(`field?: {[K]: V}`)" is read as: "a map field made only of pattern
constraints is non-empty (`{[K]: V} & struct.MinFields(1)`), optional or
not"; "The value of a pattern constraint (`[K]: [...T]`) is the type of
each entry, not a field, and is not reached either." is read as: "Each
entry of a pattern constraint is a field and is reached."; and "make all
of theirs optional, since each has a defined empty case" is read as:
"express each defined empty case as an absent field". **In the second
amendment of 2026-11-14,** the reading that the value of a pattern
constraint is not reached is withdrawn; its reading that the fields of
an entry's struct are reached stands.

## Amendment 2026-11-21 -- no definition reaches itself or carries a default

This amendment adds two rules to rule (7) of the amendment of
2026-11-20 and states which rules the lint checks on the written form.
The earlier amendments stand unchanged.

### No definition reaches itself

CUE admits a definition that names itself when the recursion ends in a
branch that does not recur, as in `#List: {head: _, tail: null | #List}`.
The contract has no use for one, and over a recursive definition the
walk of the lint through the evaluated value would not end. No
definition of the contract reaches itself, by a reference, a composition
(`#T & {...}`) or an embedding, directly or through other definitions.

### No definition carries a default

The one form of a value with a default is the default arm at a regular
field (rule (7)). A definition whose own value carries a default arm, as
in `#Port: *443 | int`, would hand the default to every field that names
it: a second form of the same statement, and at an optional field a
default the field does not show. No definition carries a default arm of
its own.

### What the lint checks on the written form

Rule (6) judges the value as the author writes it, and the lint checks
it by evaluation. Three rules it checks on the written form, because the
evaluated value does not show them: an optional field carries no
default, no definition carries one, and no definition reaches itself.
Evaluation gives every open list an implied default and drops a default
arm that another arm subsumes, so it cannot tell a written default from
none. The reference that closes a cycle is an identifier that names a
definition of its own package; an identifier qualified by an import
names a package of a lower tier, which cannot name the first one back.
While any definition reaches itself, the lint reports it and does not
walk the evaluated value, so the walk always ends.

## Amendment 2026-11-22 -- the discriminators, and a role that fixes the carriage

This amendment extends the bullet "A discriminator is written" of rule
(7) of the amendment of 2026-11-20. The earlier amendments stand
unchanged.

- The discriminator vocabularies are the deploy method, carriage, engine,
  credential and provenance source types. A provenance source writes its
  type with the required marker, as in `type!: "git"`.
- A field whose role fixes the carriage writes no discriminator: the role
  makes the statement, and a written type would be a second form of it.
  Such a field holds a definition without one. The registry of a lane and
  its storages, which the amendment of 2026-11-06 to
  [ADR-029](ADR-029-peers-are-container-egress.md) declares as endpoints
  with a server-trust anchor, hold `endpoint.#ServerTLS`, host and trust.
  A single struct that seeds a later union, as `#DeployRegistryTarget`
  does, is not such a field: it keeps its discriminator, which carries
  the marker.

## Amendment 2026-11-23 -- the default port of a keyless endpoint, and the issuer

This amendment applies the bullet "A grammar with an implied default
writes it implied" of rule (7) of the amendment of 2026-11-20 to the
URLs of the keyless endpoints of a lane and to the issuers it names. The
earlier amendments stand unchanged.

- The URLs of the keyless endpoints, Fulcio, Rekor and the timestamp
  authority, never spell out 443, the default port of https. The lane
  validation checks it in Go, as it checks the hosts of the deploy
  targets, the registries and their storages, and the peers of the
  steps and of the state captures.
- An issuer is not held to the rule. strike dials no issuer: an issuer
  is an identifier, compared byte for byte with the issuer an identity
  provider writes into its tokens and Fulcio into its certificates, and
  the identity provider chooses how it is spelled. Held to the rule, a
  lane could not name an issuer spelled with the default port. The
  issuer of the OIDC configuration and of a base SBOM signer stays
  opaque until a later decision gives it a type of its own.

## Amendment 2026-11-28 -- the discriminators of a cross-validation vector

This amendment extends the bullet "A discriminator is written" of rule
(7) of the amendment of 2026-11-20, as the amendment of 2026-11-22 did.
The earlier amendments stand unchanged.

- The boundary of a cross-validation vector is a discriminator: each
  vector definition writes it with the required marker, as in
  `boundary!: "SpecHash"`. A vector without a boundary is rejected by the
  schema, as it already was by the harness that dispatches on it.
- The validity of an attestation expectation is a discriminator too. The
  expectation is a union of two named definitions, which the walk enters
  as definitions of their own, and the arms write `valid!: true` and
  `valid!: false`: without the marker, the arm that holds only
  `valid: true` would accept `{}`.

## Amendment 2026-12-05 -- (1): the command line and the environment are parsed once, when strike starts

Rule (1) gives each value from the environment one owning parser at its
point of entry. Until this date the point of entry was wherever a value
was used: the engine client read its variables each time an engine was
built, and the source date was read when a run started and again at
every SBOM it stamped, so a value could change during a run. From this
date the point of entry is the start of strike:

- One package, `internal/config`, parses the command line and the
  environment. `cmd/strike` calls it once, before it reads a lane, with
  its arguments and the environment as `os.Environ` returns it. Each
  component receives its part of the result as a parameter; no package
  below the entry point reads the environment, and no value is read
  twice.
- Every variable the package reads is checked for every command,
  whether the command uses it or not. A variable that is set but empty
  is an error that names it, as the sharpening of rule (1) of the
  amendment of 2026-11-20 rules; no message carries a value.
- The package checks the form of each input: that it is not empty, that
  `CONTAINER_TLS_CERT` and `CONTAINER_TLS_KEY` are set together or not
  at all, that `STRIKE_AUDIT` is unset or `1`
  ([ADR-014](ADR-014-audit-transport.md)), and the grammar of
  `SOURCE_DATE_EPOCH` ([ADR-015](ADR-015-internal-clock-dispatch.md)).
  A value with a parser of its own keeps it: the engine address is
  parsed by `internal/container`, which also discovers the socket when
  no address is set and is handed `XDG_RUNTIME_DIR` for it.
- The lane file is the one positional argument of `run`, `validate` and
  `dag`, `lane.yaml` when there is none; an empty one and a second one
  are errors.
- The test scaffolding and the upgrade tool read the engine settings
  through the same parser. `STRIKE_INTEGRATION` belongs to the test
  scaffolding and is read there: unset or `1` runs the integration
  tests, `0` skips them, and every other value fails them.
- `internal/config` imports `internal/clock` alone, so by the criterion
  of [ADR-044](ADR-044-tier-assignment-criterion.md) it sits in the
  transport tier.

The flags of `verify`, the secret sources a lane names and
`SSH_AUTH_SOCK` come under this rule in amendments of their own.

## Amendment 2026-12-05 -- (1): the secrets a lane names are read once, before its first step

The amendment of the same date moved every read of the command line and
of the environment to the start of strike and left the secret sources a
lane names to an amendment of their own. They are known only once the
lane is read, so they are read right after it. From this date:

- A run reads every secret `lane.secrets` declares once, after it reads
  the lane and before anything else: an `env://` source through the
  environment strike read when it started, a `file://` source through
  the lane directory. A declared secret its source does not deliver
  fails the run before its first step. A step takes the secrets it
  references from what was read, and the tokens a deploy presents are
  checked right after the read
  ([ADR-058](ADR-058-registry-client-identity-workload-token.md) D4,
  amendment 2026-12-05).
- One reader parses every secret source, the `--registry-token` source of
  `verify` included. A variable that is set but empty and a file that is
  empty without its trailing newlines are errors that name the source.
  A source of neither form is an error that does not repeat it, because
  a caller may have given the value itself. The file of a lane's source
  is read through the lane directory, the file of the flag through the
  path check `--lane` is read through.
- Lane validation refuses a step's reference to a secret `lane.secrets`
  does not declare, and a declared secret that no step, oidc token or
  registry credential references: a run would read a secret no part of
  the lane uses.

`SSH_AUTH_SOCK` comes under this rule in an amendment of its own.

## Amendment 2026-12-06 -- (1): SSH_AUTH_SOCK is read before the first step, and a lint rule holds the environment at the entry point

The amendments of 2026-12-05 moved every read of the command line and of
the environment to the start of strike and the secrets a lane names to the
start of its run, and left `SSH_AUTH_SOCK` to an amendment of its own.
From this date:

- A run reads `SSH_AUTH_SOCK` once, with the secrets of its lane, after it
  reads the lane and before anything else, and only for a lane in which a
  step declares an ssh peer: the variable names the socket of the host
  ssh-agent those peers authenticate through
  ([ADR-038](ADR-038-protocol-mediated-ssh.md) D3, amendment 2026-12-06).
  An unset and a set but empty variable fail the run before its first
  step, with a message that names the step and the peer. The socket keeps
  its parser: the dial checks the path, the socket type and its owner.
- A forbidigo rule forbids reading the environment and writing to it
  outside the entry point `cmd/strike/main.go`, the test scaffolding
  `internal/testutil` and the upgrade tool `tools/upgrade`: `os.Getenv`,
  `os.LookupEnv`, `os.Environ`, `os.ExpandEnv`, `os.Setenv`, `os.Unsetenv`,
  `os.Clearenv` and their `syscall` counterparts. A component takes its
  part of the environment as a parameter, and strike adds nothing to its
  environment, a secret included. `t.Setenv` in a test is not matched: it
  restores the variable when the test ends.

## Amendment 2026-12-07 -- (1): the flags and the subject of verify are parsed with the command line

The amendment of 2026-12-05 moved every read of the command line to the
start of strike and left the flags of `verify` to an amendment of their
own: until this date `verify` parsed them after strike had started, and a
flag given an empty value was the same input as an absent flag. From this
date:

- `internal/config` parses the flags and the subject of `verify` with the
  rest of the command line, and `cmd/strike` hands the result to the
  verification. The flags precede the subject, and exactly one subject
  follows them.
- A flag that is set but empty is an error that names it, found by
  visiting the flags the command line set, and so is an empty subject. A
  flag error is an error of the command line like any other, and strike
  exits 1.
- `--no-engine-trust` has one form, the bare flag. Every value is refused
  but `true`, which the flag parser hands over for the bare form as well
  and cannot tell from it.
- `-h` and `-help` are a usage error: strike prints its usage and exits 1,
  as for a command it does not know.
- A value with a parser of its own keeps it: the verification parses
  `--identity`, `--issuer`, the sources `--registry-token` and
  `--registry-ca` name, the lane `--lane` names and the subject reference,
  and it refuses flags that select no mode or two.

## Amendment 2026-12-13 -- the sites of contract/attest come under the rules

The amendments of 2026-11-14 and 2026-11-20 leave each site of
`contract/attest` that does not hold the rules as a deferral the lint
names field by field, because the package is frozen for the beta line
and changes only as a ratified freeze event. Measured on 2026-11-22, the
package holds 50 such sites. They come under the rules in one freeze
event, the one that embeds the shared observed TLS server identity
([ADR-030](ADR-030-controller-side-connection-recording.md), amendment
of 2026-12-13), and afterwards the lint defers none of them.

Applied in that freeze event:

- A field with a defined empty case is optional and, when present, not
  empty: the declared peers of the sealed layer and of the SLSA external
  parameters, the sealed artifacts, the engine metadata, the provenance,
  the resolved dependencies, the byproducts and the hashes of an
  inclusion proof. The predicate of the engine-context statement and the
  engine-dependent block are absent when nothing was attributed; when
  present, each requires its peer attribution, a map of at least one
  entry whose lists are non-empty.
- The subject of each statement is a non-empty list; a deploy with
  nothing to attest fails before it signs. The addresses an observed
  peer resolved and dialed are non-empty lists of IP addresses.
- A string that carries a name, a media type, a version, a TLS version,
  a cipher suite or a checkpoint envelope is non-empty. A URI of a
  resource and the id of the builder are `primitive.#URIReference`, a
  digest map holds at least one entry, the resolver's host is an
  authority and its fingerprint a digest, and the key type of an observed
  SSH host key is one of the types such a key carries.
- The build metadata of the SLSA run details goes: nothing sets it.
