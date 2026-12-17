# ADR-061: Decision records argue the options they reject, and every claim is kept in a ledger

## Status

Accepted, 2026-12-17. Drafted against
`3b486303f712c1c932ecb962330b315dc0ac06d4`; A3 measured at
`93057b4a620b0ee0ebc8b9ed6b5e0b02c4d5d372`. Written in the format it
defines. The survey behind the context is
[the survey of 2026-12-12](research/adr-061-decision-records-and-claims-survey.md).

Changes the format of every record from this one on and the way an
existing record is revised. Introduces the claims ledger as a contract
package. Replaces the Format section of the ADR index, and amends
`self-contained-comments` in `docs/CODE-STYLE.md`: a claim id becomes
the second durable reference a comment may carry.

Prompted by [ADR-041](ADR-041-lane-as-verification-policy.md) decision
3, which chose a trust root by reference without the by-value form
ever being argued. Its first application is the retrospective
amendment of 2026-12-12 to ADR-041.

## Context

The format in the ADR index asks for Status, Context, Decision ("stated
as commitments rather than options"), Consequences and Principles. A
section on alternatives is optional; 16 of the 60 records carry one.
The format is close to the 2011 template of Michael Nygard, the one
widely used template without a place for rejected options. Most other
traditions require that place: MADR has Considered Options, the Rust
RFC template "Rationale and alternatives", the Python PEPs "Rejected
Ideas", the Kubernetes KEP template "Alternatives", the Y-statement
"and neglected". ISO/IEC/IEEE 42010 counts the architectural
alternatives not chosen as part of a decision's rationale.

ADR-041 decision 3 shows the cost. The fork before it named three
forms: the trust root by value in the lane, by reference, or not in
the lane. The record argues only against leaving it out; it gives no
reason for reference over value. The roadmap of the same day kept the
by-value form for testing and emergency override, and the code built
both. Size and structure, the reasons that would have decided between
the two forms, were never written down. Six months later the question
returned and its rationale had to be rebuilt from session
transcripts, which are not part of the tree. Nothing in the format had
asked for it.

A list of options alone does not expose a blind spot. A rejection can
only be checked against criteria that were written down, and a
decision can only be reopened on time when its assumptions were
written down. strike has one maintainer, so no review supplies the
deliberation a template otherwise prompts. Across about 5800 ADRs in
open-source repositories, most were opened directly as accepted (as
reported in the survey).

Revisions pile up. The 60 records carry 108 dated amendments in 34
records; ADR-049 carries 14. Reading the current state of such a
record means applying a chain of "is read as" clauses.

The Beta Definition of Done requires every documented promise to be
either green behind a machine-checkable gate or declared as a
limitation. The security review at `af95dfe` found at least 13
sentences of SECURITY.md false or unproven, owned by no item, and
proposed a ledger that maps each claim to the test that gates it or to
a declared limitation. Precedents exist at several weights: assurance
cases (Claims-Arguments-Evidence; the GSN Community Standard;
ISO/IEC/IEEE 15026-2 with its claims, arguments, evidence,
justifications and assumptions, which regulates structure and not the
quality of the content), seL4 (proved properties beside a separate
page of assumptions and a list of verified configurations), the
SOUNDNESS document of s2n-bignum (each risk paired with a proof, a
test or a track record, planned mitigations marked as planned), Common
Criteria (tracing in both directions, no spurious objective), and
OpenFastTrace (coverage links checked in both directions).

The records are append-only (ADR index). A code comment may cite an
ADR and nothing else durable (`docs/CODE-STYLE.md`,
`self-contained-comments`).

## Decision Drivers

- DR1 A blind spot is detectable afterwards: the rejected options and
  the criteria they were judged by are recorded when the decision is
  made.
- DR2 The record stays truthful about time: what was argued, and when,
  is never rewritten, and an argument made later is marked as later.
- DR3 Gates check structure, review checks substance: every rule added
  here is checkable by a gate, and no gate judges whether an argument
  is good.
- DR4 Code is liability: no new tool, no new Make target, few fields,
  few rules.
- DR5 Structured data is CUE under `contract/`, validated by its
  schema.
- DR6 Every documented promise is gated or declared as a limitation
  (Beta Definition of Done), and that state is checkable per claim.
- DR7 Gates are deterministic: no gate result depends on the date it
  runs.
- DR8 The current state of a decision is readable without applying a
  chain of amendments.
- DR9 Existing references keep resolving: at drafting, 839 references
  of the form ADR-NNN Dn and 39 references to an amendment date stand
  in code, documentation and roadmap.
- DR10 A gate keeps the task its documentation states.

## Considered Options

For the format of a record (D1):

- O1 Keep the current format. Rejected because nothing asks for the
  rejected options or the criteria (DR1); ADR-041 decision 3 is the
  case.
- O2 Adopt MADR 4.0 as published. Rejected because Decision Drivers
  and Confirmation are optional there, so a rejection need not cite a
  criterion (DR1), and an optional section cannot be gated as required
  (DR3).
- O3 A full template after Tyree and Akerman (positions, assumptions,
  constraints, argument, implications, related artifacts). Rejected
  because most of its sections add authoring cost without a rule a
  gate can check (DR4).
- O4 A mandatory core of drivers, considered options with a cited
  driver for every rejection, assumptions, confirmation and a revisit
  trigger. Chosen (D1).

For the existing records (D2, D3):

- O5 Move all 60 records to an archive and rebuild them in the new
  format, folding the amendments into a synthesis. Rejected because a
  rebuilt record presents reconstructed options as if they had been
  weighed at the time, which erases the evidence of the blind spots
  this record exists to expose (DR1, DR2); because the 878 references
  would point into rewritten text (DR9); and because every synthesis
  re-interprets amendments and needs a fresh audit against the code
  (DR4).
- O6 Leave the records as they are and apply the format to new records
  only. Rejected because heavily amended records stay hard to read
  (DR8).
- O7 Leave the records in place, record a blind spot found later in a
  retrospective amendment, and consolidate a record that reaches a
  threshold of amendments into a successor in the new format. Chosen
  (D2, D3).

For the content of a claim (D4):

- O8 One method field (proof, test, argument, assumed). Rejected
  because it merges whether a claim can be proved with what secures it
  today: a claim that is provable in principle and tested today has no
  place (DR1, DR6).
- O9 A review date per claim, with a maximum age the gate enforces.
  Rejected because the gate result would depend on the date it runs
  (DR7).
- O10 A full assurance-case graph (GSN, SACM). Rejected because a
  viable open-source project does not keep the machinery of a full
  argument graph current over its lifetime, and a closed project is
  not realistically different; the published cases the survey found
  are fragments (DR4).
- O11 Separate fields for provability and for current evidence, and
  nothing in the actual state without evidence. Chosen (D4).

For the place of the ledger and its check (D5):

- O12 A CUE file under `docs/`, checked by `lintcue`. Rejected because
  `lintcue` would walk Markdown and test files outside its stated task
  (DR10), and the CUE would live outside `contract/` (DR5).
- O13 A CUE file under `docs/`, checked by `lintdoc` alone. Rejected
  because CUE outside `contract/` escapes the contract rules (DR5) and
  `lintdoc` would validate the schema itself (DR4).
- O14 A Markdown table checked by `lintdoc`. Rejected because a table
  has no schema (DR5) and needs a parser of its own (DR4).
- O15 The contract package `contract/claims`, checked as a contract by
  `lintcue -contract`, its cross-references checked by `lintdoc`.
  Chosen (D5).

For marking (D6):

- O16 A marker at every normative sentence of every accepted record.
  Rejected because it edits append-only records (DR2).
- O17 The ledger points at existing records; markers sit in
  documentation files, in records from this one on, and at the tests
  and gates that evidence a claim. Chosen (D6).

For references from code (D7):

- O18 Keep the ADR as the only durable reference a comment may carry,
  and let the ledger list its tests one way. Rejected because a test
  that was renamed or that no claim lists cannot be detected from the
  test side (DR3).
- O19 A claim id becomes a durable reference a comment may carry.
  Chosen (D7).

## Decision

1. **Format (O4).** Every record from ADR-061 on has these sections in
   this order: Status, Context, Decision Drivers, Considered Options,
   Decision, Assumptions, Consequences, Confirmation, Revisit when,
   Principles. A section of sources may follow Principles. Serves DR1,
   DR3, DR4.
   - Status names the date and the commit the record was drafted
     against. Its values are Proposed, Accepted, Rejected and
     Superseded by ADR-NNN, with the qualifiers the index defines.
   - A Proposed record is a draft and may be edited. Its first
     transition to Accepted makes it append-only.
   - Decision drivers are numbered DR1 to DRn. Decisions keep D1 to
     Dn, the form every existing reference uses.
   - Considered options are numbered O1 to On, at least two, the
     chosen ones included. An option that is not chosen ends with
     "Rejected because" and cites at least one driver. Every driver is
     cited by at least one rejection or decision.
   - The decision is a numbered list of commitments. Each names the
     option it chooses and the drivers it serves.
   - Assumptions are numbered A1 to An, or the section says "None."
   - Consequences include the negative ones.
   - Confirmation names the claims the record makes, by claim id. The
     author assigns the ids when drafting.
   - Revisit when names at least one observable condition that reopens
     the decision.

2. **Retrospective amendment (O7).** When an existing record is found
   to have decided without arguing an option, a dated amendment titled
   "Considered Options (retrospective)" records the drivers as they
   apply, the options with their evaluation against those drivers, and
   what was missed. It changes no decision text and makes no decision;
   a new decision takes its own route. Its title marks the argument as
   later than the decision. Serves DR1, DR2.

3. **Consolidation (O7).** A record carries at most five revising
   amendments; a retrospective amendment does not count. A revision
   that would add a sixth is made instead as a successor in the format
   of decision 1, which supersedes the record in full and states
   "Consolidates ADR-NNN as of YYYY-MM-DD". The successor carries a
   table that maps every decision and amendment of the old record to
   its own decisions, so a reference of the form ADR-NNN Dn stays
   resolvable; options it reconstructs are marked retrospective.
   Records above the threshold at drafting (ADR-049, ADR-040, ADR-055,
   ADR-051, ADR-046) are frozen at their count until consolidated.
   Records at the threshold (ADR-017, ADR-041, ADR-044) take no further
   revising amendment. Serves DR2, DR8, DR9.

4. **Claim (O11).** A claim is a statement strike makes about itself
   that can be judged true or false. The ledger holds one entry per
   claim, with these fields. Serves DR1, DR6.

   | Field | Content | Rule |
   |---|---|---|
   | id | `C-NNN` | stable; never reused |
   | statement | the claim | verbatim where a source sentence carries it |
   | sources | where strike makes the claim: a documentation file and anchor, or ADR-NNN with its decision | at least one |
   | principles | the principles the claim serves, by their index names | at least one |
   | adrs | the records that define and shaped the claim; the first is the record that defines it | at least one |
   | state | `is` (actual state) or `should` (target state) | required |
   | proof | either not provable, with the reason; or provable, with the approach, a status (open, planned, done) and, when done, the proof artifact | required |
   | evidence | the tests and gate checks that prove or safeguard the claim; a gate check states how its result is reproduced | required for `is`, absent for `should`; the reproduction is described as a mechanism or algorithm, no particular implementation is required |
   | roadmap | the items that establish the actual state | required for `should`, with at least one open item; for `is`, done items only |
   | assumptions | conditions the claim depends on | absent when none |
   | scope | the configurations in which the claim holds | absent when it holds in all |

   Nothing is in the actual state without evidence. A test is evidence
   by running it. A gate check is evidence when its entry states how
   anyone can reproduce its result: a mechanism or an algorithm is
   enough, as the Beta Definition of Done admits a documented offline
   verification beside a target in `make check`. A statement strike
   can neither evidence nor plans to is not a claim; it is documented
   as an assumption or a limitation. A record from ADR-061 on assigns
   the ids of the claims it defines, in Confirmation; for a claim whose
   defining record is older, the ledger entry assigns the id and names
   that record first in adrs. The ledger lists the ids of removed
   claims as retired, so no id is reused.

5. **Place and check (O15).** The ledger is the contract package
   `contract/claims`, in the wire tier beside `trustlayers`:
   governance data, not embedded at runtime, not generated into Go
   types, not exported. `lintcue -contract` checks it as it checks
   every contract package, and it checks the data of every contract
   package for concreteness, so a row that leaves a required field out
   fails as a row with a disallowed value does. `lintdoc` loads it and
   finds:
   1. a source, principle, record, evidence entry or roadmap item a
      claim names that does not exist;
   2. an evidence entry without a marker naming the claim, and a
      marker naming a claim that does not list the marked place;
   3. a claim sourced in a documentation file or in a record from
      ADR-061 on whose marker is missing there;
   4. a claim in the target state whose roadmap items are all done;
   5. a claim in the actual state that names a roadmap item not done;
   6. a claim that names a record superseded in full;
   7. a claim or a marker that uses a retired id.

   `lintdoc` also checks the format of decision 1 for every record from
   ADR-061 on, and the amendment count of decision 3. Serves DR3, DR4,
   DR5, DR7, DR10.

6. **Markers (O17).** An existing record is named in the sources of a
   claim (ADR-NNN with its decision) and is not edited. A documentation
   file (README, SECURITY.md, ARCHITECTURE.md, DESIGN-PRINCIPLES.md)
   carries `[C-NNN]` at the sentence that makes the claim. A record
   from ADR-061 on lists its claims in Confirmation. The test or gate
   check an evidence entry names carries `claim: C-NNN` in the doc
   comment of that function. Serves DR2, DR3.

7. **References (O19).** A claim id joins the ADR id as a durable
   reference a comment may carry; `self-contained-comments` in
   `docs/CODE-STYLE.md` is amended accordingly. Serves DR3.

## Assumptions

- A1 One maintainer or a small group ratifies every record, without a
  formal vote or quorum; the format stands in for the deliberation a
  formal review would supply.
- A2 Which sentences of a documentation file are normative is a
  judgment of review. The gate checks that markers resolve and that
  every claim sourced in a file is marked there; it cannot find a
  normative sentence that carries no marker.
- A3 `lintcue -contract` checks the ledger as it checks every contract
  package: its walk reaches every field of the definitions of
  `contract/claims`, and it rejects a row the schema does not admit, a
  row that leaves a required field out included. Measured at `93057b4`
  on a scratch package: the walk reached every field, and lintcue
  rejected every row with a value the schema does not admit; a row
  without a required field passed lintcue and failed `cue vet -c`, which
  decision 5 answers with a concreteness check.
- A4 Roadmap item ids are stable, so the ledger may point at them. The
  ledger points; the item store tracks.
- A5 Recording drivers and rejected options makes blind spots
  detectable afterwards. No study in the survey shows that it improves
  decisions; this record relies on auditability, not on a measured
  effect.

## Consequences

- The Format section of `docs/ADR-INDEX.md` is replaced by a statement
  of decisions 1 to 3 that points here.
- `self-contained-comments` in `docs/CODE-STYLE.md` permits claim ids,
  and its restatements in `AGENTS.md`, `AI-WORKFLOW.md` and
  `AI-ORCHESTRATION.md` follow.
- The new package `claims` takes a tier entry in `lintcue` and appears
  in the package lists of `AGENTS.md`, `contract/README.md` and
  `docs/SPEC-PACKAGE-LAYERING.md`. Its schema follows the empty-value
  rule of ADR-049: a field without content is absent, never empty.
- `lintcue -contract` checks the data of every contract package for
  concreteness, not only the ledger. Every package under `contract/`
  passed `cue vet -c` at `93057b4`.
- `lintdoc` loads CUE (cuelang is already a module dependency) and
  gains the checks of decision 5. No new Make target.
- Seven records are queued for consolidation (decision 3).
- ADR-041 receives the first retrospective amendment, dated
  2026-12-12. It stays at five revising amendments, so the next
  revision of its decision 3, the form of the trust root, is made as
  its consolidating successor.
- The ledger makes the bar of the Beta Definition of Done checkable
  per claim: a claim in the actual state is a gated promise, and a
  claim in the target state appears in the documentation as a declared
  limitation. This record does not change the Definition of Done.
- Negative: every record takes longer to write; the ledger must be
  kept current with tests and items; `contract/` changes more often;
  `lintdoc` grows. A ledger that tries to cover every sentence becomes
  a liability of its own, so the first population covers SECURITY.md
  only.

## Confirmation

The claims this record makes. The ids are assigned here; the entries
land with the implementing work.

- C-001 Every record from ADR-061 on has the sections of decision 1,
  at least two considered options, a cited driver for every rejected
  option, and every driver cited.
- C-002 No record carries more revising amendments than decision 3
  allows.
- C-003 Every claim is either in the actual state, with at least one
  evidence entry that exists and names the claim back and no roadmap
  item that is not done, or in the target state, with at least one
  open roadmap item.
- C-004 Every claim marker names a claim that lists the marked place,
  and every claim sourced in a marked place carries its marker there.
- C-005 No retired claim id is used.

## Revisit when

- The number of maintainers, or other circumstances, require a formal
  procedure of vote or approval for decisions (A1 no longer holds).
- A tool for machine-readable assurance cases becomes usable that
  reads CUE or JSON without a new dependency.

## Principles

- Enforcement is structural, not discretionary -- the alternatives and
  the evidence are required by gates, not by diligence.
- Meaning is single-sourced -- a claim has one home, the ledger;
  documents and tests point at it.
- Observation over declaration -- a claim is in the actual state only
  with evidence that observes it.
- CUE first -- the ledger is a contract package validated by its
  schema.
- Reproducibility is enforced, not hoped for -- no gate result depends
  on the date it runs.
- Code is liability -- no new tool and no new target; the checks
  extend the two existing linters.

## Sources consulted at authoring (2026-12-12)

- MADR 4.0.0 template:
  https://github.com/adr/madr/blob/4.0.0/template/adr-template.md
- Rust RFC template:
  https://github.com/rust-lang/rfcs/blob/main/0000-template.md
- PEP 1 and PEP 12: https://peps.python.org/pep-0001/,
  https://peps.python.org/pep-0012/
- Kubernetes KEP template:
  https://github.com/kubernetes/enhancements/blob/master/keps/NNNN-kep-template/README.md
- ISO/IEC/IEEE 42010 conceptual model:
  http://www.iso-architecture.org/42010/cm/
- seL4 proofs and assumptions:
  https://sel4.systems/Verification/proofs.html,
  https://sel4.systems/Verification/assumptions.html
- s2n-bignum SOUNDNESS.md:
  https://github.com/awslabs/s2n-bignum/blob/main/SOUNDNESS.md
- OpenFastTrace: https://github.com/itsallcode/openfasttrace
- Clippy `undocumented_unsafe_blocks`:
  https://github.com/rust-lang/rust-clippy/blob/master/clippy_lints/src/undocumented_unsafe_blocks.rs
- [The survey of 2026-12-12](research/adr-061-decision-records-and-claims-survey.md)
  behind the context: ADR practice, assurance cases, empirical studies.
