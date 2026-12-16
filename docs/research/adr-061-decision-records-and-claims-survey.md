# ADR format and claims ledger for strike: precedents and a minimal enforceable design

Survey of 2026-12-12, written for ADR-061. An AI research agent
(Claude) compiled it from public sources; the analysis lane converted it
to this document. The operator reviewed it on 2026-12-12. Numbers and
quotes are as the cited sources report them. Most were not checked
again independently; the caveats at the end name the weak points.
Bracketed numbers refer to the source list at the end.

Two editorial notes, added at review:

- **GSN in practice.** Finding 4 says that none of the OSS precedents
  uses a full GSN graph. That holds for the precedents surveyed, and no
  public example of a complete GSN graph turned up at all. The most
  widely cited published GSN case, NASA's case for the Swift Unmanned
  Aircraft System, describes itself as a fragment of a preliminary
  safety case [63].
- **Where ADR-061 departs from the recommendations.** ADR-061 adopts
  recommendation A, but it does not leave the existing records
  untouched without limit: a record reaching five revising amendments
  is consolidated into a successor in the new format. ADR-061 adopts
  recommendation B with two changes. Provability and current evidence
  are separate fields, not one `method` field. There is no review date,
  because a gate result must not depend on the date the gate runs.

## Summary

Make "Considered Options" mandatory and machine-checkable, and require
every rejected option to carry a one-line reason that names a decision
driver. For claims, keep a small CUE-validated ledger that separates
proved, tested, argued and assumed claims, as seL4, s2n-bignum and
Common Criteria do. Borrow vocabulary from the heavyweight
assurance-case frameworks (GSN, SACM, the Trustable Software
Framework), but do not adopt them wholesale.

- **ADRs.** Every major decision-record tradition already requires
  rejected alternatives: Y-statements ("and neglected"), MADR
  ("Considered Options"), Rust RFCs ("Rationale and alternatives"),
  Python PEPs ("Rejected Ideas"), Kubernetes KEPs ("Alternatives"), and
  ISO/IEC/IEEE 42010, which counts "alternatives not chosen" as part of
  rationale. Nygard's original template, which strike's current format
  resembles, is the outlier. Listing options alone does not expose
  blind spots. The rejection also has to be tied to explicit criteria
  (decision drivers), and the decision needs a "Confirmation" link to
  evidence and a revisit trigger.
- **Claims ledger.** The strongest precedents are assurance cases:
  Claims-Arguments-Evidence (CAE), GSN and ISO/IEC/IEEE 15026-2, whose
  five components are claims, arguments, evidence, justifications and
  assumptions. For security projects the best models are seL4 (proved
  properties, a separate assumptions page, a verified-configurations
  matrix), the SOUNDNESS.md of AWS s2n-bignum (each risk mapped to a
  proof, a test or a track-record argument), and Common Criteria
  rationales (tracing in both directions, with "no spurious" rules).
  Requirements-as-code tools such as OpenFastTrace show how a linter
  can check links between claims and tests in both directions.
- **Recommendation.** Add five mandatory ADR fields: Decision Drivers,
  Considered Options (at least two, each with a reason), Assumptions,
  Confirmation, and Revisit when. Leave the 60 existing ADRs untouched
  and use dated retrospective amendments. Add a CUE ledger whose entries
  carry `id, statement, source, state (is|should), method
  (proof|test|argument|assumed), assumptions, scope, principles, adrs,
  evidence|roadmap`. Have the linter enforce the cross-references, not
  the quality of the argument. The evidence that any of this improves
  decisions is weak; treat it as a measure of auditability, not a
  guarantee of quality.

## Finding 1: how established ADR formats handle alternatives

| Precedent | Alternatives field | Status in template | Other fields relevant to finding blind spots |
|---|---|---|---|
| Nygard (2011) | None (Title, Status, Context, Decision, Consequences) [1][2] | -- | Negative consequences required; superseded records stay in place [3][4] |
| MADR 4.0.0 (17 Sep 2024) | "Considered Options" plus "Pros and Cons of the Options"; the outcome is phrased "Chosen option: X, because ..." [3][5] | Considered Options and Decision Outcome are core; Decision Drivers, Consequences, Confirmation and Pros/Cons are marked optional | Decision Drivers (criteria); Confirmation (how compliance is checked); status includes "rejected" and "superseded by ADR-NNNN" [6][7][8] |
| Y-statements (Zdun, Capilla, Tran, Zimmermann, IEEE Software 2013) | "... we decided for X and neglected <other options>" [9] | Core clause; Zimmermann glosses it as "alternatives not chosen (not to be forgotten!)" [10] | "accepting <downside>", "because <rationale>" [11] |
| Tyree and Akerman (IEEE Software 2005) | "Positions": the viable options considered | Core | Assumptions, Constraints, Argument, Implications, Related requirements, decisions and artifacts [12][13] |
| ISO/IEC/IEEE 42010 | Rationale covers "decisions that have been made and architectural alternatives not chosen" [14] | Normative: rationale is required for key or essential decisions [15][16] | Decisions linked to concerns; consequences for other decisions |
| Rust RFC template | "Rationale and alternatives": "What other designs have been considered and what is the rationale for not choosing them?" and "What is the impact of not doing this?" [17] | Core section | Drawbacks, Prior art, Unresolved questions [18] |
| Python PEP 1 and PEP 12 | "Rejected Ideas" | Suggested section; PEP 1 asks that rejected ideas be "recorded along with the reasoning as to why they were rejected" [19] | Meant to stop the same idea being raised again; Superseded-By header [20][19] |
| Kubernetes KEP template | "Alternatives" (and "Drawbacks") [21] | Template section (older derived templates marked it optional) [22] | Test Plan, Risks and Mitigations, Implementation History [21] |
| UK DSIT/GDS ADR Framework (4 Nov 2025) | Template fields reported as title, date, status, context, decision, consequences, people consulted, links [23] | Mandated only for cross-government decisions | Four decision levels with named decision-makers and escalation criteria [23][24] |

Three independent traditions -- academic templates, the RFC and PEP
processes of language governance, and an international standard --
converge on rejected alternatives with a stated reason as the core of
rationale. The seL4 RFC template copies the Rust structure directly,
which shows the practice has reached security-critical open source
[25]. strike's format before ADR-061, with alternatives optional and
used in 16 of 60 ADRs, is essentially Nygard's. It is the format that
let the trust-root decision of ADR-041 happen, because it offered no
place where the choice between by value and by reference had to be
argued.

## Finding 2: what makes blind spots detectable later

- **Criteria, not only options.** MADR's outcome grammar ("Chosen
  option ... because ... comes out best") becomes auditable only when
  Decision Drivers exist, because a reader can then check each rejected
  option against them. A list of options without criteria cannot show
  why the wrong one won.
- **Assumptions as a field of their own.** The Assumptions section of
  Tyree and Akerman is the earliest precedent [26]. The assurance-case
  standards (15026-2, GSN, CAE) make assumptions mandatory, explicit
  components [27][28][29]. A decision usually goes stale because an
  assumption changed, not because the decision text was wrong [26].
- **Confirmation, a link to evidence.** The Confirmation section of
  MADR 4.0 turns an ADR into something checkable ("Check project
  dependencies ...", "Decide whether and when to review the decision")
  [30]. This is the natural hook into the claims ledger.
- **Status lifecycle and immutability.** Nygard keeps superseded ADRs
  in place [4]. MADR adds "rejected" and "superseded by" [8]. PEPs use
  Replaces and Superseded-By headers [20]. None of the precedents
  defines a retrospective amendment. strike's dated "Supersedes ... is
  read as ..." convention is already stricter than the norm.
- **A signal of deliberation.** An ICSA 2026 study by de Santana Junior
  et al. found that of 5,800 open-source ADRs about 3,674 (about 63
  percent) were opened directly with status "accepted" or an
  equivalent, "bypassing the deliberative context that ADRs are
  intended to capture". For a single maintainer this is the default,
  so the template has to force the deliberation that a review would
  otherwise supply.

## Finding 3: empirical evidence (weak but consistent)

- Cognitive biases are common in architecture decisions. Zalewski,
  Borowa and Ratkowski (ECSA 2017) ran a workshop with 14 practitioners
  and analyzed 12 biases. Follow-up work by Borowa, Zalewski and Kijas
  (ICSA 2021) found anchoring, optimism and confirmation bias the most
  influential on architectural technical debt.
- Debiasing works only partly and was tested mostly on students. In the
  ECSA 2022 experiment of Borowa et al. with 44 master's students, the
  reasoning of 10 of 12 teams improved after a one-hour workshop, but
  the treatment "does not completely eliminate the impact of the
  biases". No study was found that shows a mandatory alternatives
  section improving decision quality. The case for it rests on
  auditability and on the theory of design rationale, not on measured
  outcomes.
- ADR practice in open source is thin. Buchgeher et al. (an MSR study,
  IEEE Access 2023) found 921 GitHub repositories with over 5,000 ADRs;
  about half had only one to five ADRs, and most used Nygard's
  template. The ICSA 2026 study by de Santana Junior et al. found that
  ADR-related variables "exhibit predominantly small correlations with
  code quality and productivity metrics". A 2026 study of the content
  of ADRs from about 550 repositories (Miccio, Tommasel and Diaz-Pace,
  arXiv:2609.07375) found that "alternatives, decisions drivers, and
  some quality concerns remain under-documented" and that open-source
  ADRs "should not necessarily be treated as exemplary documentation
  artifacts".
- Practitioners drop complex templates. One analysis notes that
  templates with many sections, such as that of Tyree and Akerman,
  "play no role" in GitHub repositories [31]. This argues for a small
  mandatory core.

## Finding 4: precedents for a claims ledger

| Precedent | Core elements | What it contributes to strike's ledger |
|---|---|---|
| CAE (Adelard, Bloomfield) | Claim ("a statement ... that can be assessed to be true or false"), Argument, Evidence, Defeaters; "Claims that are asserted as true without justification become assumptions" | The claim, argument and evidence triple; an unsupported claim is named as an assumption rather than hidden [28][32][33] |
| GSN Community Standard v3 (SCSC-141C) | Goal, Strategy, Solution, Context, Assumption, Justification; the Undeveloped decorator; a dialectic extension (counter-goals, defeaters) | "Undeveloped" is the formal precedent for target-state claims: open work shown honestly rather than left out [29][34][35] |
| ISO/IEC/IEEE 15026-2 | "five principal components ... claims, arguments, evidence, justifications, and assumptions"; it regulates existence and structure, "not ... the quality of the contents" | Confirms the scope of the linter: check structure and links, not the quality of arguments [27][36] |
| Common Criteria (CC:2022 Part 1, CEM) | Threats, organizational security policies and assumptions lead to objectives, which lead to security functional requirements; "No spurious objectives", "No spurious SFRs"; "all assumptions are upheld" [37] | Completeness rules in both directions: no orphan claims, no orphan tests |
| seL4 | A proof statement per property; a separate Assumptions page ("Assumptions are not limitations or problems"); a matrix of verified configurations; the virtual-memory part "not from first principles ... potential for human error"; some properties "implied" [38][39] | Claim, method, explicit assumptions and scope; grades of rigor within "proved" [40][41] |
| s2n-bignum SOUNDNESS.md | "no formal verification is absolute"; a risk table A1 to D3, each risk paired with a mitigation marked as proof, test (Wycheproof, NIST CAVP, co-simulation) or track record; planned mitigations marked; "Functions not yet covered ... rely solely on the coding discipline and empirical testing" [42] | The closest existing analogue of a security claims ledger, including the marking of target against actual state |
| s2n-tls | SAW proofs scoped to HMAC and the handshake state machine; ctverif for specific constant-time functions [43] | Coverage scoped per component and per tool |
| Rust `// SAFETY:` and the Clippy lint `undocumented_unsafe_blocks` | The lint "Checks for `unsafe` blocks and impls without a `// SAFETY: ` comment" [44] | A linter that enforces that an argument exists at each assumed invariant, not that it is correct |
| Eclipse Trustable Software Framework (trudag) | A graph of Expectations, Assertions and Evidence in git; "Only make claims that you provide evidence for"; scores by subject-matter experts and validators | A claims graph native to git and checked by a linter; its numeric scoring is heavier and weakly grounded [45][46][47][48] |
| OpenFastTrace | Specification items with `Covers:` and `Needs:`; source-code tags such as `[impl->dsn~...~1]`; detects missing coverage, outdated revisions, orphans | A concrete mechanism for linking claims and tests in both directions, and for detecting stale revisions [49][50][51][52] |
| OpenSSF Security Insights v2.x | A closed CUE schema for security posture (assessments, path to the threat model, tools) | Metadata only, not a claims register; its CUE schema fits strike's toolchain for a SECURITY-INSIGHTS file, but it cannot hold evidence per claim [53][54] |

The assurance precedents (CAE, GSN, 15026, CC) define the conceptual
fields. The security precedents in open source (seL4, s2n-bignum) show
the practical form: a plain document that states claims, methods,
assumptions and coverage, and labels planned work honestly. None of the
open-source precedents uses a full GSN graph; they use structured prose
or tables (see the editorial note at the top). That matches "code is
liability".

## Mapping strike's required ledger fields to the precedents

| strike field | Precedent terms | Notes |
|---|---|---|
| What the claim is | CAE Claim; GSN Goal; seL4 property statement | Must be assessable as true or false (CAE) [55]. Quote the normative sentence verbatim from its source |
| Formally provable, and how | seL4 (Isabelle/HOL), s2n-bignum (HOL Light), s2n-tls (SAW, ctverif) [56][57][43] | seL4 shows that "proved" also needs grades: from first principles or not, implied [39] |
| Design principles served | Tyree and Akerman "related principles"; CC objectives | Many to many [58] |
| ADRs that influenced it | Tyree and Akerman "related decisions"; links between decisions and concerns in 42010 | Linter: the referenced ADR exists; a superseded ADR is a finding |
| Target state or actual state | GSN Undeveloped; the planned mitigations of s2n-bignum, set in italics | The precedents mark the absence of support. None uses a binary field for target and actual state, but the idea matches |
| Target state: roadmap items | KEP Implementation History and graduation criteria | Linter: not empty for a target-state claim |
| Actual state: tests | GSN Solution; CAE Evidence; OpenFastTrace `Covers` | Linter: the test exists and references the claim id back [59][29] |

Fields the precedents treat as essential and strike's list lacks:

1. **Assumptions**, required by 15026-2, GSN, CAE, CC and seL4. This is
   the most important omission.
2. **Scope or configuration**: the verified configurations of seL4, the
   coverage per component of s2n-tls [57][43]. A claim such as
   "rootless" holds only under named runtimes and kernels.
3. **Argument or justification** for a claim secured by argument: CAE
   Argument, GSN Strategy and Justification, CC rationale.
4. **Review trigger or last-reviewed date**: `last-reviewed` in
   Security Insights, "when to review" in the Confirmation of MADR, and
   the GSN practice of tying the case to change control [34][60].
5. **Defeaters or known limitations**: CAE and the dialectic extension
   of GSN v3 [33][35]. Optional, but useful for honest text in
   SECURITY.md.

Numeric confidence scores (Trustable) exist as a precedent, but they
are poorly grounded and add maintenance. Skip them.

## Recommendations

### A. A minimal enforceable ADR format (from ADR-061 on)

Mandatory sections; the linter checks that they are present and checks
the cross-references:

1. **Status, Date, Principles**, as before, with the lifecycle
   `proposed | accepted | rejected | superseded-by ADR-NNN`.
2. **Context**, as before.
3. **Decision Drivers**, numbered, the criteria. Lint: at least one.
4. **Considered Options**, at least two, the chosen one included. Each
   option not chosen carries "Rejected because: ..." citing at least one
   driver. Lint: at least two options; every rejected option cites an
   existing driver; every driver is cited at least once (a driver nobody
   cites is a smell). A review prompt, not a lint rule: is the
   structural inverse of the chosen option listed (by value against by
   reference, inline against pinned, push against pull)? And Rust's
   "What is the impact of not doing this?" [17]
5. **Decision**, commitments phrased "Chosen: X, because ...".
6. **Assumptions**, numbered, or the explicit word "none". Lint:
   present.
7. **Consequences**, negative ones included.
8. **Confirmation**, claim ids and test names. Lint: every referenced id
   exists in the ledger.
9. **Revisit when**, a falsifiable trigger (for example "Sigstore
   changes the distribution format of the trusted root").

Append-only handling: do not edit the 60 existing ADRs. For the
trust-root ADR, and any other found deficient, add a dated amendment
titled "Considered Options (retrospective, YYYY-MM-DD)" that argues both
alternatives and states which assumption or driver was missed. The
label keeps the record honest about when the argument was made. None of
the precedents has this exact mechanism; supersession in PEPs and in
Nygard's records is the nearest, so this is a reasonable extension, not
established practice. The index can then report the ADRs with
retrospective options, which itself measures blind spots over time.

### B. A minimal claims-ledger schema (CUE)

The sketch as the survey proposed it (ADR-061 departs from it; see the
editorial note at the top):

```cue
#Claim: {
  id:          =~"^C-[0-9]{3}$"            // stable, never reused
  statement:   string                       // verbatim normative sentence
  source:      [...string]                  // "SECURITY.md#anchor", "ADR-042"
  state:       "is" | "should"
  method:      "proof" | "test" | "argument" | "assumed"
  tool?:       string                       // e.g. "cue vet", "go test", "fuzz"
  assumptions: [...string] | *[]            // A-ids or text
  scope:       string                       // configurations where it holds
  principles:  [...string] & [_, ...]       // at least one
  adrs:        [...string] | *[]
  if state == "is" && method != "assumed" { evidence: [...string] & [_, ...] }
  if state == "should" { roadmap: [...string] & [_, ...] }
  if method == "proof" { tool: string, artifact: string }
  if method == "argument" { argument: string }
  reviewed:    string                       // date
}
```

Linter rules, each backed by a precedent:

1. **Coverage** (CC "no spurious", OpenFastTrace): every normative
   sentence in SECURITY.md and accepted ADRs carries an inline
   `[C-NNN]` marker, and every ledger entry is referenced by at least
   one source.
2. **Evidence in both directions**: each evidence test exists and
   carries a `// claim: C-NNN` marker; each marker points to an existing
   claim (no orphan tests).
3. **Honest target state** (GSN Undeveloped, s2n-bignum): a target-state
   claim must name roadmap items, and its source sentence must use
   future or planned wording, which the linter can check against a list
   of keywords.
4. **Proof claims** name tool and artifact. Assumed claims cannot
   appear as unqualified statements of actual state in SECURITY.md.
5. **Staleness**: warn when a referenced ADR is superseded or the review
   date is older than N months.

Keep the linter out of judging the quality of arguments; 15026-2 itself
regulates only structure [36]. The quality of arguments stays a task
for review.

## Caveats

- **Weak evidence base.** No controlled study was found showing that
  mandatory alternatives sections or claims ledgers improve outcomes.
  The debiasing studies are small and mostly on students. The
  recommendations rest on convergent practice and auditability, not on
  measured effect.
- **Secondary or snippet sources.** The wording of ISO/IEC/IEEE
  42010:2022 ("shall include or reference rationale for each essential
  architecture decision") came from a third-party copy [15], and the
  quotes from CC:2022 and from Clippy from search snippets of the
  official files. The field list of the UK framework came from a
  secondary summary. The precedents disagree on whether alternatives
  are mandatory: parts of the tooling around MADR label "Considered
  Options" optional, while the template treats it as core [61][62].
- **Not verified in this short pass.** arc42 section 9, the Go proposal
  design-doc template, Backstage ADRs, AWS Prescriptive Guidance, the
  ThoughtWorks Radar, IETF RFC practice, OMG SACM, UL 4600, Def Stan
  00-56, NIST guidance, SLSA conformance documentation, the threat
  models of Sigstore and in-toto, and HACL*. They may add detail but are
  unlikely to change the recommended core.
- **Risk of overreach.** A ledger that tries to cover every sentence
  becomes a liability of its own. Start with SECURITY.md and the
  security-relevant ADRs, and grow from there.

## Sources

The links are as the research agent recorded them. Several are
secondary (blogs, mirrors, slides); the primary ones are the template
repositories, the standards pages and the project documents.

1. adr.github.io, ADR templates -- https://adr.github.io/adr-templates/
2. dev.to, ADR template and example -- https://dev.to/oleksandr_tytarenko/architecture-decision-record-adr-template-and-example-1i80
3. fenbs.ai, ADR template -- https://fenbs.ai/blog/architecture-decision-record-template
4. quixli.io, architecture decision record -- https://quixli.io/resources/blog/architecture-decision-record
5. archyl.com, ADR best practices -- https://www.archyl.com/blog/architecture-decision-records-best-practices
6. MADR -- https://adr.github.io/madr/
7. dev.to, ADR template and example -- https://dev.to/sascha-ms/architecture-decision-records-template-and-example-3d11
8. MADR 4.0.0 template -- https://github.com/adr/madr/blob/4.0.0/template/adr-template.md?plain=1
9. Speaker Deck, Markdown architectural decision records -- https://speakerdeck.com/koppor/markdown-architecturaldecisionrecords-capturing-decisions-where-the-developer-is-working
10. Zimmermann, architecture decision making -- https://ozimmer.ch/practices/2020/04/27/ArchitectureDecisionMaking.html
11. ResearchGate, Sustainable Architectural Design Decisions -- https://www.researchgate.net/publication/259470965_Sustainable_Architectural_Design_Decisions
12. Tyree and Akerman template -- https://github.com/jamesmh/architecture_decision_record/blob/master/adr_template_by_jeff_tyree_and_art_akerman.md
13. fabian-kleiser.de, documenting architecture decisions -- https://www.fabian-kleiser.de/blog/documenting-architecture-decisions/
14. ISO/IEC/IEEE 42010 conceptual model -- http://www.iso-architecture.org/42010/cm/
15. Scribd copy of ISO/IEC/IEEE 42010:2022 -- https://www.scribd.com/document/805855007/ISO-software-Architecture-2010-2022
16. ISO/IEC FDIS 42010 -- http://www.iso-architecture.org/ieee-1471/docs/_PRIVATE/ISO-IEC-FDIS-42010.pdf
17. Rust RFC template -- https://github.com/rust-lang/rfcs/blob/main/0000-template.md
18. Rust RFC template (mirror) -- https://gitlab.com/rust-lang/rfcs/blob/master/0000-template.md
19. PEP 1 (mirror) -- https://peps-dir-aaturner.readthedocs.io/en/latest/pep-0001/
20. PEP 12 -- https://peps.python.org/pep-0012/
21. Kubernetes KEP template -- https://github.com/kubernetes/enhancements/blob/master/keps/NNNN-kep-template/README.md
22. ingress-nginx KEP template -- https://kubernetes.github.io/ingress-nginx/enhancements/YYYYMMDD-kep-template/
23. dotwork.com, architecture decision records -- https://dotwork.com/post/architecture-decision-records
24. UK government, Architectural Decision Record Framework -- https://www.gov.uk/government/publications/architectural-decision-record-framework/architectural-decision-record-framework
25. seL4 RFC template -- https://github.com/seL4/rfcs/blob/main/0000-template.md?plain=1
26. dev.to, the assumption under an ADR -- https://dev.to/andriiboyko/the-adr-that-rots-isnt-the-decision-its-the-assumption-under-it-3mnd
27. ISO/IEC 15026-2 (course copy) -- https://wildart.github.io/MISG5020/standards/ISO-15026-2.pdf
28. Bloomfield and Netkachova, building blocks for assurance cases -- https://www.adelard.com/media/5nxjuhn5/bloomfieldnetkachovabuildingblocksforassurancecases.pdf
29. arXiv 2407.04961 -- https://arxiv.org/html/2407.04961v1
30. MADR examples -- https://adr.github.io/madr/examples.html
31. ResearchGate, Architecture Decisions: Demystifying Architecture -- https://www.researchgate.net/publication/3248217_Architecture_Decisions_Demystifying_Architecture
32. Adelard, CAE -- https://www.adelard.com/asce/cae/
33. CAE mini guide 2, main concepts -- https://claimsargumentsevidence.org/wp-content/uploads/2025/08/w3602v20_CAE_mini_guide_2_Main_concepts.pdf
34. nhimg.org, security assurance cases guide -- https://nhimg.org/security-assurance-cases-guide
35. lemmatica.io, glossary -- https://lemmatica.io/docs/concepts/glossary
36. ANSI webstore, ISO/IEC 15026-2 -- https://webstore.ansi.org/standards/ds/DSISOIEC150262011
37. Common Criteria part 1 -- https://oc.ccn.cni.es/documentos/criterios-y-metodologias/12-common-criteria-parte-1-introduction-and-general-model/file
38. seL4 proofs -- https://sel4.systems/Verification/proofs.html
39. seL4 assumptions -- https://sel4.systems/Verification/assumptions.html
40. Techdirt -- https://www.techdirt.com/2023/09/06/move-over-software-developers-in-the-name-of-cybersecurity-the-government-wants-to-drive/
41. ironvelo.com, verification -- https://ironvelo.com/verification/
42. s2n-bignum SOUNDNESS.md -- https://github.com/awslabs/s2n-bignum/blob/main/SOUNDNESS.md
43. s2n-tls tests (Sourcegraph) -- https://sourcegraph.com/r/github.com/aws/s2n-tls/-/tree/tests
44. Clippy `undocumented_unsafe_blocks` -- https://github.com/rust-lang/rust-clippy/blob/master/clippy_lints/src/undocumented_unsafe_blocks.rs
45. Eclipse TSF, tool usage -- https://pages.eclipse.dev/eclipse/tsf/tsf/tools/usage.html
46. Eclipse TSF project -- https://projects.eclipse.org/projects/technology.tsf
47. Eclipse TSF, compliance -- https://pages.eclipse.dev/eclipse/tsf/tsf/compliance.html
48. Eclipse SDV, TSF case study -- https://eclipsesdv.org/wp-content/uploads/2025/12/2026-02-24_Case_Study_TSF.pdf
49. OpenFastTrace AI skills -- https://github.com/itsallcode/openfasttrace-ai-skills/blob/main/skills/openfasttrace/SKILL.md
50. SlideShare, Xen safety -- https://www.slideshare.net/slideshow/xen-safety-embedded-oss-summit-april-2024-v4pdf/267336351
51. open-very-fast-trace -- https://github.com/jFiedler24/open-very-fast-trace
52. DeepWiki, OpenFastTrace -- https://deepwiki.com/itsallcode/openfasttrace
53. OpenTelemetry community issue 3925 -- https://github.com/open-telemetry/community/issues/3925
54. API Evangelist, OpenSSF Security Insights -- https://standards.apievangelist.com/store/openssf-security-insights
55. CAE mini guide 1, one-page guidance -- https://claimsargumentsevidence.org/wp-content/uploads/2025/08/w3601v20_CAE_mini_guide_1_One_page_guidance.pdf
56. s2n-bignum -- https://github.com/awslabs/s2n-bignum/
57. seL4 verified configurations -- https://docs.sel4.systems/projects/sel4/verified-configurations.html
58. Architectural knowledge: getting to the core -- https://scispace.com/pdf/architectural-knowledge-getting-to-the-core-3174cxzv8f.pdf
59. NASA CertWare, CAE -- https://nasa.github.io/CertWare/cae.html
60. OSV schema, security-insights.yml -- https://github.com/ossf/osv-schema/blob/main/security-insights.yml
61. hidekazu-konishi.com, ADR templates and operations -- https://hidekazu-konishi.com/entry/architecture_decision_records_templates_and_operations.html
62. joshrotenberg.com, ADR formats -- https://joshrotenberg.com/adrs/formats.html
63. NASA NTRS 20120016812, Automating the Generation of Heterogeneous Aviation Safety Cases (added at review) -- https://ntrs.nasa.gov/citations/20120016812
