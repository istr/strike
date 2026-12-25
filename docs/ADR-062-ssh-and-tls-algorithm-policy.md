# ADR-062: A lane can only narrow the fixed, tiered set of SSH and TLS algorithms strike offers

## Status

Accepted, 2026-12-21. Drafted against
`50f20dd2d366e64ff51f9730cce146e815c669f1`. Written in the format of
[ADR-061](ADR-061-decision-records-and-claims-ledger.md).

Introduces an algorithm policy for every SSH and TLS connection of a
lane, strike as client and as server, and a lane declaration that narrows
it. Leaves the trust anchors of
[ADR-024](ADR-024-ssh-peer-server-trust-enforcement.md) and
[ADR-056](ADR-056-tls-trust-anchor-as-inline-certificate.md) unchanged.

Supersedes in part [ADR-032](ADR-032-peer-tls-version-floor.md), whose
TLS 1.2 set excludes ChaCha20-Poly1305 and whose TLS 1.3 suites cannot
be restricted: D2 admits the ChaCha20 suites in tier 3, and D7 enforces
the TLS 1.3 suites a lane admits. Amends
[ADR-038](ADR-038-protocol-mediated-ssh.md), whose amendment of
2026-12-20 offers only the host key algorithms the declared key types
admit, for three key types: D4 widens `#HostKeyType` and takes the
offered algorithms from the list of D1. ADR-038 records it in its
amendment of 2026-12-21.

Prompted by item-0002: the upstream SSH client negotiates host key
algorithms without restriction, so a declared RSA key can be
authenticated with a SHA-1 signature.

## Context

What strike offers at `50f20dd`:

- **SSH upstream (capsule bridge).** The client config sets only the
  user, the agent signers and the pinned host key callback
  (`internal/capsule/capsule.go:506-510`). golang.org/x/crypto v0.61.0
  therefore offers its own defaults:
  - host keys: certificate algorithms and `ssh-rsa` with SHA-1
    (`ssh/common.go:179-194`),
  - key exchange: `diffie-hellman-group14-sha1`, which x/crypto itself
    marks insecure (`ssh/common.go:98-112`),
  - MACs: `hmac-sha1` and the insecure `hmac-sha1-96`
    (`ssh/common.go:147-158`).

  The host key pin is a byte comparison (`capsule.go:433-449`). It
  catches a wrong key, but not a weak signature over the right key. The
  default host key order also puts ECDSA before Ed25519. A server that
  holds both keys, for a lane that declares only the Ed25519 key,
  presents the ECDSA key, and the pin fails although a declared key
  exists.
- **TLS clients.** `internal/transport/dial.go:23-36` limits TLS 1.2 to
  the four AEAD/ECDHE suites of BSI TR-02102-2 and sets no groups.
  `internal/registry/reads.go:50` builds its own config, with TLS 1.2 as
  the minimum and no suite restriction. crypto/tls of Go 1.27.5:
  - ignores the order of `CipherSuites` and does not let TLS 1.3 suites
    be configured (`crypto/tls/common.go:730-745`),
  - ignores the order of `CurvePreferences` (`common.go:809-811`),
  - offers PQC hybrids first and demotes 256-bit ECC by default
    (`defaults.go:26-49`),
  - has no setting for signature schemes, and `ConnectionState` reports
    only the suite and the group.
- **Whose order decides.** In SSH the first algorithm of the *client's*
  list that the server also supports wins (RFC 4253 section 7.1;
  `findCommon` in x/crypto `ssh/common.go:416-428`). A server-led order
  exists only as `draft-bider-ssh-server-algs-00`, which x/crypto does
  not implement. In TLS the server selects, and a Go client cannot state
  an order at all.

Reference positions:

- **BSI TR-02102-4, version 2026-01** (SSH):
  - Key exchange: DH group exchange with p of at least 3000 bits,
    DH groups 15 and 16, and ECDH over P-256, P-384 and P-521, each
    until 2031.
  - Encryption: AES-GCM and AES-CTR.
  - MAC: HMAC-SHA-256 and HMAC-SHA-512.
  - Server authentication: ECDSA over P-256, P-384 and P-521, X.509
    ECDSA, and DSA until 2029.
  - Neither Curve25519, Ed25519, RSA nor ChaCha20 is listed.
  - Section 3.3 announces the hybrids `mlkem768nistp256-sha256` and
    `mlkem1024nistp384-sha384` once their RFC exists. RFC 10042 (August
    2026) defines them together with `mlkem768x25519-sha256`. x/crypto
    implements only the last.
  - Section 3.2.1 asks implementations to give recommended algorithms
    high priority and others low priority or none.
- **BSI on the omissions.** The omission is a preference, not a verdict.
  - Curve25519: an IFG decision of 2019 reports no known cryptanalytic
    argument against it for ECDH, but a general preference for
    verifiably random curves.
  - ChaCha20: a reply of 2023 reports no known weakness in ChaCha20 or
    ChaCha20-Poly1305, and a preference for AES because of its NIST
    selection and long analysis.
  - TR-03116-4 (2025) lets federal TLS servers offer a ChaCha20 suite
    below the TR-02102-2 suites where interoperability requires it.
  - The TR-02102 web page (December 2026) admits X25519MLKEM768 in
    TLS 1.3.
  - A BSI notice of 15 December 2026, updated 18 December, advises as a
    precaution replacing 256-bit curves promptly by curves of at least
    384 bits. The cryptanalytic results behind it are preprints and not
    validated.
- **ECCG Agreed Cryptographic Mechanisms v3.0 (December 2026).** Lists
  X25519, X448 and EdDSA as admissible and X25519MLKEM768 as
  recommended. It still agrees no stream cipher.
- **ANSSI.** Accepts x25519, x448 and ChaCha20 in its TLS guide and its
  selection guide.
- **Security levels in tier 2 of the key exchange list.**
  - NIST SP 800-57 Part 1 Rev. 5 (Table 2) rates P-256 at 128 bits,
    P-384 at 192 and P-521 at 256.
  - 4096-bit MODP DH (group 16) is rated at 152 bits by NIST SP 800-56A
    Rev. 3 (Appendix D, Table 25, as an upper bound) and by RFC 9142
    (Table 4), and at 150 bits by RFC 3526 (section 8) and RFC 7919
    (Appendix A.3).
  - Guidance that ranks finite-field DH below ECDH gives cost and
    bandwidth as the reason, not strength. OpenSSH 10.0 removed it from
    the server defaults for that reason.
- **Keys strike generates itself.** The SSH front holds one Ed25519 host
  key (`internal/front/front.go:58`). The mediator's CA and its leaves
  use ECDSA P-256 (`internal/transport/ca.go:66,181`).
- **ML-DSA for SSH.** Exists only as drafts:
  `draft-sfluhrer-ssh-mldsa-08` and `draft-ietf-sshm-composite-sigs-01`.
  x/crypto implements `ssh-mldsa-44`, `-65`, `-87` and
  `ssh-mldsa44-ed25519` from them, under Go 1.27 outside FIPS 140 v1.0
  mode (`ssh/doc.go:20-21`, `ssh/mldsa.go:5`).
- **X448.** Neither x/crypto/ssh nor crypto/tls implements it.

## Decision Drivers

- DR1 No algorithm that is broken or deprecated as insecure is offered
  on a connection of a lane.
- DR2 SSH and TLS follow one policy: the same tiers, the same kind of
  declaration and the same failure behaviour.
- DR3 When the admitted set and the peer's offer intersect, the
  handshake succeeds; the order never causes a failure.
- DR4 Quantum-safe mechanisms come first wherever the libraries strike
  uses implement them.
- DR5 A lane reaches the strict BSI TR-02102 profile by declaration
  alone. Without a declaration, BSI-recommended algorithms still come
  before other admissible ones (TR-02102-4 section 3.2.1).
- DR6 The policy a lane runs under can be read from the lane: admitted
  values come from enums, the order is fixed and documented, and
  nothing is free text.
- DR7 The outcome depends on the admitted set, not on the order of a
  declaration.
- DR8 strike implements no cryptographic algorithm and no protocol
  extension. It uses x/crypto and crypto/tls as they are.
- DR9 Common git hosts and registries stay reachable under the default
  policy.
- DR10 A lane states its policy once, for all of its connections.
- DR11 Membership and order are defined in one place.
- DR12 Keys strike generates itself follow the precautionary BSI advice
  of December 2026: curves of at least 384 bits.

## Considered Options

For the order (D1, D2):

- O1 The lane declares a preference order, which strike sends as the
  SSH client order. Rejected because crypto/tls ignores a client order,
  so TLS could not follow it (DR2), and because two lanes with the same
  set could then negotiate differently (DR7).
- O2 strike's fixed, documented order; the lane narrows the set.
  Chosen (D1, D2, D5).
- O3 The server's order. Rejected because SSH gives the client's order
  priority, and a server-led order would need a protocol extension that
  exists only as a draft and that x/crypto does not implement (DR8).

For the base of the lists (D1 to D3):

- O4 BSI TR-02102 strictly. Rejected because x/crypto implements none
  of the hybrids BSI announces for SSH, so SSH would get no quantum-safe
  key exchange (DR4), and because hosts without an ECDSA host key would
  become unreachable (DR9).
- O5 BSI TR-02102 as the base, plus documented deviations for
  algorithms that ECCG ACM v3 or ANSSI admit and that no source deems
  insecure. Chosen (D1, D2, D3).
- O6 BSI TR-02102 as the base, with deviations for quantum-safe
  algorithms only. Rejected because hosts with only Ed25519 or RSA host
  keys would become unreachable (DR9), while the strict profile is
  reachable by declaration under O5 anyway (DR5).
- O7 The library defaults minus what the library marks insecure.
  Rejected because membership and order would change with a library
  release, without a decision (DR6).

For the ordering rule (D1, D2):

- O8 Three tiers in every list: 1 quantum-safe, 2 BSI-recommended,
  3 other admissible; the stronger first within a tier. Chosen (D1, D2).
- O9 Strength alone, regardless of listing. Rejected because the
  default order would put algorithms BSI does not list before ones it
  recommends (DR5).

For the declaration (D5, D6):

- O10 One lane-wide declaration with an explicit subset per list, its
  values taken from the enums. Chosen (D5, D6).
- O11 A declaration on each endpoint. Rejected because a lane would
  state its policy at every endpoint (DR10).
- O12 A named profile. Rejected because what a profile admits could
  not be read from the lane (DR6).

For the place of the order (D8):

- O13 One ordered list per enum in the contract, emitted to Go by
  genenums. Chosen (D8).
- O14 A Go slice beside the policy, which a test pins to the enum.
  Rejected because membership would stand in CUE and order in Go
  (DR11).

For TLS 1.3 (D7):

- O15 After each TLS handshake, strike checks the negotiated suite and
  group against the admitted set and closes the connection when they
  fall outside it. Chosen (D7).
- O16 Leave TLS 1.3 suites to Go. Rejected because a strict lane could
  not exclude ChaCha20 in TLS 1.3 (DR5).

For the sides where strike is the server (D9):

- O17 The SSH front holds one host key per admitted host key type it can
  generate, and the container's client picks among them by its own
  order. Chosen (D9).
- O18 The SSH front holds one host key of the first admitted type.
  Rejected because a container client that lacks that type could not
  connect, although the lane admits types it supports (DR3).
- O19 The mediator's CA and leaf keys use ECDSA P-384. Chosen (D9).
- O20 The mediator's CA and leaf keys stay on ECDSA P-256.
  Rejected because P-256 is a 256-bit curve (DR12).

## Decision

1. **SSH lists (O2), (O5), (O8).** strike offers these algorithms on
   every SSH connection it opens for a lane, in this order, narrowed by
   the lane (D5). Serves DR1, DR3, DR4, DR5, DR7, DR9.

   | List | Tier 1 | Tier 2 | Tier 3 |
   |---|---|---|---|
   | key exchange | `mlkem768x25519-sha256` | `ecdh-sha2-nistp521`, `ecdh-sha2-nistp384`, `diffie-hellman-group16-sha512`, `ecdh-sha2-nistp256` | `curve25519-sha256` |
   | cipher | -- | `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | `chacha20-poly1305@openssh.com` |
   | MAC | -- | `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512`, `hmac-sha2-256` | -- |
   | host key | `ssh-mldsa-87`, `ssh-mldsa-65`, `ssh-mldsa44-ed25519`, `ssh-mldsa-44` | `ecdsa-sha2-nistp521`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp256` | `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256` |

   Deviations from TR-02102-4, each documented here:
   - Tier 1 and tier 3 as a whole.
   - AES-GCM in the OpenSSH form that x/crypto implements.
   - The encrypt-then-MAC forms of the two listed HMACs, ranked first
     because the construction is stronger.

   Within tier 2 of the key exchange list the order follows the security
   levels in the Context: P-521 (256 bits), P-384 (192), group 16 (150 to
   152), P-256 (128).

   x/crypto adds the alias `curve25519-sha256@libssh.org` by itself
   (`ssh/common.go:598`).

2. **TLS sets (O2), (O5), (O8).** Every TLS client strike builds for a
   lane admits these sets, narrowed by the lane (D5). crypto/tls fixes
   the order; the tiers decide membership and the strict profile, not
   the choice. Serves DR1, DR2, DR4, DR5.

   | Set | Tier 1 | Tier 2 | Tier 3 |
   |---|---|---|---|
   | TLS 1.2 suites | -- | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` |
   | TLS 1.3 suites | -- | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` | `TLS_CHACHA20_POLY1305_SHA256` |
   | groups | `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768` | `secp384r1`, `secp521r1`, `secp256r1` | `x25519` |

   One construction builds every such client config, the registry read
   path included. Signature schemes are not declarable while crypto/tls
   offers no setting for them.

3. **Excluded algorithms (O5).** No enum admits:
   - an algorithm that x/crypto or crypto/tls marks insecure,
   - a SHA-1-based signature, MAC or key exchange,
   - DSA,
   - certificate and security-key (`sk-`) host key algorithms,
   - DH group exchange, because x/crypto accepts moduli from 2048 bits
     (`ssh/kex.go:601`) and TR-02102-4 asks for at least 3000,
   - DH group 14,
   - a TLS suite that uses CBC or lacks forward secrecy,
   - pure ML-KEM without a classical part,
   - an algorithm that no library strike uses implements; X448 is the
     current case.

   Serves DR1, DR8.

4. **SSH host keys (O2).**
   - `#HostKeyType` gains `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`,
     `ssh-mldsa-87`, `ssh-mldsa-65`, `ssh-mldsa44-ed25519` and
     `ssh-mldsa-44`.
   - The host key algorithms offered to a peer are the list of D1 in its
     order, narrowed by the lane and by the types of the peer's declared
     keys. `ssh-rsa` maps to `rsa-sha2-512` and `rsa-sha2-256`; every
     other type maps to its own name.
   - The type is read from the parsed key.

   Serves DR3, DR7.

5. **Lane declaration (O2), (O10).** A lane may declare, once, which
   algorithms it admits.

   ```cue
   algorithms?: {
       ssh?: {
           keyExchange?: [...]  // values of the key exchange enum
           cipher?:      [...]
           mac?:         [...]
           hostKey?:     [...]
       }
       tls?: {
           tls12CipherSuite?: [...]
           tls13CipherSuite?: [...]
           group?:            [...]
       }
   }
   ```

   The rules:
   - Values are the enum values of D1 and D2, spelled as their IANA
     registries spell them.
   - A list that is absent admits the full list.
   - A list that is present is not empty, carries no duplicate, and its
     order has no meaning.
   - The declaration applies to every SSH and TLS connection of the
     lane. As a client: the upstreams of step peers, registries, keyless
     endpoints, the deploy target, the DoT resolver and the container
     engine. As a server: the SSH front and the TLS mediator toward the
     container (D9).

   Serves DR5, DR6, DR10.

6. **Parse-time check (O10).** A lane in which an SSH peer has no
   admitted host key algorithm for its declared keys is rejected when
   the lane is parsed. Serves DR3.

7. **TLS check (O15).** After each TLS handshake strike checks the
   negotiated suite and group against the admitted sets and closes the
   connection with an error when either falls outside them. Serves DR5.

8. **One home for the order (O13).** Each enum is defined once in the
   contract, together with an ordered list of its values in the order of
   D1 or D2. genenums emits that list to Go, and the policy reads it from
   there. The tables above are the state this record decides. Changing a
   list is an amendment of this record. Serves DR6, DR11.

9. **Server sides (O17), (O19).**
   - The SSH front admits the lane's key exchange, cipher and MAC lists.
   - It holds one host key per admitted host key type that strike can
     generate, and the container's `ssh_known_hosts` lists all of them.
     An RSA host key has 3072 bits.
   - The TLS mediator admits the lane's groups and checks each handshake
     as D7 states.
   - The mediator's CA and its leaf certificates use ECDSA P-384.

   Serves DR2, DR3, DR12.

## Assumptions

- A1 x/crypto v0.61.0 and crypto/tls of Go 1.27.5 implement the listed
  algorithms correctly. strike does not verify those implementations.
- A2 The GODEBUG settings `tlsmlkem`, `tlssecpmlkem` and
  `tlsdemote256ecc` do not change an explicitly configured
  `CurvePreferences` set. Not measured; measured when D2 is implemented.
- A3 The git hosts and registries lanes use offer at least one host key
  type, key exchange and suite of the default policy. Not measured for
  self-hosted servers.
- A4 The ML-DSA names follow drafts and may change before an RFC.
  Whether any common SSH server offers an ML-DSA host key is not known;
  until one does, tier 1 of the host key list stays unused.

## Consequences

- The contract gains the enums with their ordered lists and the lane
  field of D5. `#HostKeyType` widens. genenums emits ordered lists.
- The SSH upstream client sets its key exchange, cipher, MAC and host
  key lists explicitly. A lane that declares only an Ed25519 key no
  longer fails when its server also holds an ECDSA key.
- TLS 1.2 gains the two ChaCha20 suites in the default policy. The
  registry read path and the container engine client take the shared
  construction.
- The SSH front generates several host keys at start, an RSA key among
  them when the lane admits RSA; the mediator's keys move to P-384.
- Negative:
  - A server that offers only SHA-1 key exchange, SHA-1 signatures, DH
    group exchange or group 14 becomes unreachable.
  - A strict lane cannot reach a peer that offers no BSI-recommended
    algorithm, by design.
  - TLS signature schemes stay undeclared.
  - SSH has quantum-safe key exchange only through the X25519 hybrid
    until x/crypto implements the hybrids BSI announces.
  - ML-DSA stays unused until servers offer it.
  - genenums grows, and the contract changes with every list update.
- The negotiated SSH algorithms are recorded per connection, as the
  ADR-038 amendment of 2026-12-20 states. TLS keeps its record in
  `transport.ConnectionIdentity`.

## Confirmation

The claims this record makes. The ids are assigned here; the entries
land with this record in the target state, and the implementing work
moves them to the actual state.

- C-006 Every SSH connection of a lane, strike as client or as server,
  offers exactly the admitted values of each list, in the order of the
  contract.
- C-007 Every TLS connection of a lane, strike as client or as server,
  completes only with a negotiated suite and group in the admitted sets.
- C-008 No enum of the policy admits an algorithm that x/crypto or
  crypto/tls marks insecure, a SHA-1-based signature, MAC or key
  exchange, DSA, or a TLS suite with CBC or without forward secrecy.
- C-009 A lane in which an SSH peer has no admitted host key algorithm
  for its declared keys is rejected when the lane is parsed.
- C-010 Without a lane declaration, every list puts tier 1 before tier 2
  before tier 3.

## Revisit when

- x/crypto implements `mlkem768nistp256-sha256` or
  `mlkem1024nistp384-sha384`.
- crypto/tls gains a setting for signature schemes or for TLS 1.3
  suites.
- A revision of TR-02102 changes the listed algorithms or its advice on
  curve size, or ECCG ACM agrees a stream cipher.
- ML-DSA for SSH becomes an RFC or its names change, or a library strike
  uses implements X448.
- A peer a lane needs is unreachable under the default policy.

## Principles

- Restricted by default, relaxed only with reason -- every deviation
  from the BSI base is listed with its source.
- Peers are declared -- what a lane admits on the wire is part of the
  declaration.
- Enforcement is structural, not discretionary -- the parse-time check
  and the check after a TLS handshake refuse, not warn.
- Meaning is single-sourced -- membership and order live in one place in
  the contract.
- CUE first -- the enums, their order and the lane field are contract.
- Code is liability -- strike implements no algorithm and no extension.

## Sources consulted at authoring (2026-12-21)

- BSI TR-02102-4, version 2026-01 (PDF supplied by the operator).
- BSI TR-02102 page, December 2026:
  https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html
- BSI IFG decision on Curve25519, 2019: https://fragdenstaat.de/dokumente/3194/
- BSI reply on ChaCha20, 2023:
  https://fragdenstaat.de/en/request/nicht-empfehlung-von-cipher-suite-tls-chacha20-poly1305-sha256-fuer-tls1-3-in-tr-02102-2/
- BSI TR-03116-4, 2025:
  https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03116/BSI-TR-03116-4.pdf
- ECCG Agreed Cryptographic Mechanisms v3.0, December 2026:
  https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf
- ANSSI TLS guide v1.2:
  https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-recommandations_de_securite_relatives_a_tls-v1.2.pdf
- BSI notice on AI models and cryptography, 15 December 2026:
  https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html
- NIST SP 800-57 Part 1 Rev. 5 (Table 2); NIST SP 800-56A Rev. 3
  (Appendix D, Table 25): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/nist.sp.800-56Ar3.pdf
- RFC 3526 section 8; RFC 7919 Appendix A.3; RFC 9142 Table 4:
  https://www.rfc-editor.org/rfc/rfc9142.html
- OpenSSH 10.0 release notes: https://www.openssh.org/txt/release-10.0
- RFC 4253 section 7.1; RFC 10042: https://www.rfc-editor.org/rfc/rfc10042.txt
- draft-bider-ssh-server-algs-00:
  https://datatracker.ietf.org/doc/draft-bider-ssh-server-algs/
- draft-sfluhrer-ssh-mldsa-08, draft-ietf-sshm-composite-sigs-01 (as cited
  in x/crypto `ssh/doc.go`).
- golang.org/x/crypto v0.61.0 (`f33c338f61b1`): `ssh/common.go`,
  `ssh/keys.go`, `ssh/kex.go`, `ssh/client.go`, `ssh/mldsa.go`.
- Go 1.27.5 (`f5502b7`): `crypto/tls/common.go`, `defaults.go`,
  `cipher_suites.go`.

## Amendment 2026-12-23 -- connections are named by their direction, the policy covers the key strike authenticates with, and RSA keys have a minimum size

The planning of the SSH part at `d0f82b0`, read against x/crypto
v0.61.0, found one wrong phrase, one gap and one outdated assumption.

**The direction of a connection.** strike is never the server of a peer.
It accepts SSH and TLS connections in two places only, both from its own
step containers: the SSH front and the TLS mediator. "As client or as
server" therefore misnames the scope. C-006 and C-007 now read, here and
in the ledger:

- C-006: Every SSH connection strike opens to a peer offers exactly the
  admitted values of each list, in the order of the contract, with the
  host key list narrowed to the types of the declared keys of the peer.
  The SSH front accepts from a step container only the admitted values.
- C-007: Every TLS connection strike opens for a lane, and every TLS
  connection the mediator accepts from a step container, completes only
  with a negotiated suite and group in the admitted sets.

The front does not offer its values in the order of the contract. In SSH
the order of the client decides (RFC 4253 section 7.1), so nothing
depends on the order of the front. x/crypto also fixes it in part: an
accepting side lists `rsa-sha2-256` before `rsa-sha2-512` for an RSA
host key (`sendKexInit`, `ssh/handshake.go`).

**The key strike authenticates itself with.** D1 names the host key
algorithms, but not the algorithm with which strike signs at the peer.
For an RSA key of the agent, x/crypto falls back to `ssh-rsa`, a SHA-1
signature, when the peer sends no `server-sig-algs` extension or shares
no algorithm with it (`pickSignatureAlgorithm`, `ssh/client_auth.go`).
That contradicts DR1. The rules:

- The host key list of D1 is also the list for the client
  authentication. A key of the agent is offered only when the list holds
  an algorithm for it. A SHA-1 signature, a DSA key and a security key
  (`sk-`) are therefore excluded, as D3 excludes them for host keys. For
  an SSH certificate of the agent, the algorithm of the certified key
  decides.
- An RSA key signs with `rsa-sha2-512` before `rsa-sha2-256`, and never
  with `ssh-rsa`. Between the keys, the order of the agent stays.
- When no key of the agent is left, the connection fails with an error
  that says so.
- The lane narrows this list by a field of its own, `clientKey?` beside
  `hostKey?` in `ssh?` of D5, with values of the same enum. The peer
  chooses its host key and the operator the key of the agent, so one
  field cannot stand for both.

The front applies the same list to the key a step container
authenticates with.

The strict BSI profile of DR5 treats both lists alike: TR-02102-4,
section 3.7, refers for the client authentication to the algorithms of
the server authentication. That section was read in version 2020-01
only, not in version 2026-01.

**RSA keys.** An RSA key has at least 3000 bits, the declared host key
of a peer and the key of the agent alike. It is the bound TR-02102-4
sets for p in the DH group exchange, and x/crypto checks only an upper
bound (`parseRSA`, `ssh/keys.go`). A shorter host key is an error when
the lane is parsed; a shorter key of the agent is not offered. Serves
DR1.

**The enums and their lists.** `contract/endpoint/algorithms.cue` holds
the SSH part of D8: the enums `#SSHKeyExchange`, `#SSHCipher`, `#SSHMAC`
and `#SSHSignatureAlgorithm`, each derived from its ordered list. The
last one is the host key list of D1 in both of its roles. genenums emits
one function per list, which returns a new slice.

**The keys of the front.** The front holds a key of every type of D4,
Ed25519 and P-256 included, and strike generates them only for a lane
with an SSH peer. DR12 holds where strike picks the curve, which is the
mediator alone. At the front the client in the container picks among the
keys, and DR3 goes first.

**A4 is outdated.** OpenSSH 10.6 of 2026-10-06 enables
`ssh-mldsa44-ed25519`, and the Debian package 1:10.6p1-1 generates a
host key of this type by default. A common server can therefore offer a
host key of tier 1, against what A4 and the Consequences say. The names
`ssh-mldsa-44`, `ssh-mldsa-65` and `ssh-mldsa-87` still follow a draft.

**Consequences.**

- An RSA key of the agent no longer works at a server that sends no
  `server-sig-algs`, and at no server when it has fewer than 3000 bits.
- A lane that declares an RSA host key with fewer than 3000 bits is
  rejected.
- A lane without an SSH peer generates no host keys for the front.

**Revisit when**, in addition: an operator needs a security key (`sk-`)
at a peer.

**Supersedes, in this record:**

- In Status, "strike as client and as server" is read as "opened by
  strike or accepted from a step container".
- In Considered Options, "For the sides where strike is the server (D9)"
  is read as "For the connections strike accepts from a step container
  (D9)".
- In D5, "The declaration applies to every SSH and TLS connection of the
  lane. As a client: the upstreams" is read as "The declaration applies
  to every SSH and TLS connection strike opens for the lane: the
  upstreams", and "As a server: the SSH front and the TLS mediator
  toward the container (D9)." as "It applies as well to every connection
  the SSH front and the TLS mediator accept from a step container (D9)."
- The title of D9, "Server sides", is read as "Connections from step
  containers".
- In Confirmation, C-006 and C-007 are read as above.

Sources: x/crypto v0.61.0 (`ssh/client_auth.go`, `ssh/handshake.go`,
`ssh/keys.go`); RFC 4253 section 7.1; BSI TR-02102-4, version 2020-01,
section 3.7: https://epflicht.ulb.uni-bonn.de/download/pdf/594095;
OpenSSH 10.6 release notes: https://www.openssh.org/txt/release-10.6;
Debian bug 1142934: https://bugs.debian.org/1142934.

## Amendment 2026-12-24 -- a lane may name any subset of the TLS 1.3 suites, the check runs in the handshake, and the policy covers strike verify

The planning of the TLS part at `d11d93f`, read against crypto/tls of Go
1.27.5, found a limit that D7 does not state, a connection that no lane
could narrow, connections that no decision covers, and an assumption
that is incomplete.

**The TLS 1.3 suites.** crypto/tls takes no list of TLS 1.3 suites, on
either side of a connection. A client offers all three, and a server
picks by a fixed order (`processClientHello`,
`handshake_server_tls13.go`): `TLS_AES_128_GCM_SHA256` first, or
`TLS_CHACHA20_POLY1305_SHA256` first when the host has no AES hardware
or the client does not put an AES-GCM suite first. A lane may still name
every subset that is not empty, but D7 can then refuse a connection
although both sides support an admitted suite. DR3 does not hold for
these suites:

- A lane that admits `TLS_AES_256_GCM_SHA384` alone gets a connection
  through the mediator only from a client that offers no other suite of
  the three, and to a peer only when the peer picks that suite.
- A lane that excludes ChaCha20 loses the connection of a client that
  offers it when the client puts it first or the host of the mediator
  has no AES hardware.

Rejected: a list that must contain `TLS_AES_128_GCM_SHA256`. RFC 9846,
section 9.1, makes that suite mandatory to implement only where no
application profile says otherwise. RFC 9151 is a profile that asks for
`TLS_AES_256_GCM_SHA384`, and a lane under it could not say so. Also
rejected: no declaration for these suites, because no lane could then
reach the strict BSI profile (DR5).

**The check.** D7 now reads:

> Every TLS configuration strike builds checks the negotiated suite and
> group against the admitted sets while the handshake runs, resumed
> handshakes included. A handshake outside them fails with an error that
> names the value and, where a lane narrows the set, the field of the
> lane. In a full TLS 1.2 handshake strike opens, the group is not yet
> known to this check; crypto/tls refuses a group strike did not offer.

The check stands in `VerifyConnection` of the shared construction of D2.
It therefore also covers a connection that strike configures but never
holds, such as the one to the container engine. Rejected: a check at
each place that dials, which a further place could leave out.

**The container engine.** D5 names the connection to the engine, but
`strike run` opens it before it reads the lane. The order changes:
`strike run` validates the lane first and connects after it, so the lane
narrows that connection as well. It keeps its minimum of TLS 1.3.

**strike verify.** `strike verify` runs no lane and can work without
one. Its connections take the full sets of D2, and no lane narrows them,
not even the one it is given as a policy. C-007 now reads, here and in the
ledger:

- C-007: Every TLS connection strike opens, and every TLS connection the
  mediator accepts from a step container, completes only with a
  negotiated suite and group in the admitted sets.

**The lane declaration.** The field of D5 is `algorithm`, in the
singular like the fields below it. No attestation repeats it: the sealed
`laneDigest` binds every byte of the lane.

**The TLS enums.** `contract/endpoint/algorithms.cue` holds the TLS part
of D8: `#TLS12CipherSuite`, `#TLS13CipherSuite` and `#TLSGroup`, each
derived from its ordered list. The order states the tiers of D2;
crypto/tls does not follow it.

**A2 is incomplete.** The GODEBUG settings `tlskex` and `tlsauth`, which
Go 1.27.5 has by a backport, apply to every configuration, one with an
explicit `CurvePreferences` included. They only restrict, so they admit
nothing outside the policy, but a value other than `all` can make a
handshake fail. The three settings A2 names leave the membership of an
explicit set as it is; `tlsdemote256ecc` changes its order.

**The host keys of the front in ADR-017.** The amendment of
[ADR-017](ADR-017-cross-validation-vectors.md) on complete inputs says
that `RenderKnownHosts` renders the synthetic host key of the front on
every line. The front holds one key per type (D9), so the vector input
`front_key` is a list, and the output has one line per host and key.

**Consequences.**

- `strike run` reports an invalid lane without contacting the engine.
- `strike verify` no longer reaches a registry that supports only suites
  or groups outside D2.
- A setting for signature schemes exists as `tlsauth`, but for the whole
  process, so no lane can narrow them with it.

**Supersedes, in this record:**

- In Status, "every SSH and TLS connection of a lane" is read as "every
  SSH and TLS connection of a lane and every TLS connection of
  `strike verify`".
- In D5, `algorithms?` is read as `algorithm?`.
- D7 is read as above.
- In Revisit when, "a setting for signature schemes or for TLS 1.3
  suites" is read as "a setting in `tls.Config` for either".
- In Confirmation, and in the amendment of 2026-12-23, C-007 is read as
  above.

Sources: Go 1.27.5 (`crypto/tls/defaults.go`, `policy.go`, `common.go`,
`handshake_client.go`, `handshake_server_tls13.go`, `doc/godebug.md`);
RFC 9846 section 9.1: https://www.rfc-editor.org/rfc/rfc9846.html;
RFC 9151 section 7: https://www.rfc-editor.org/rfc/rfc9151.html.

## Amendment 2026-12-25 -- the contract may import the standard package list

D5 says that a list a lane declares carries no duplicate. CUE states this as
`list.UniqueItems()`, which needs the import of the standard package `list`.
At `40b9ff8` the tier check admits `struct` alone, as the amendment of
2026-11-20 to [ADR-049](ADR-049-type-discipline-internal-seams.md) says.

The check exists for the direction of the tiers
([ADR-048](ADR-048-contract-type-semantics.md)): a contract package imports
only from a lower tier. A standard package is part of CUE and adds no edge
between contract packages, so nothing in that rule speaks against `list`. It
was left out because the contract did not need it.

`list` is admitted by name, beside `struct`. Every other import from outside
the contract stays a finding, so a further one is a decision of its own.

**The field form.** A list whose entries must differ is written
`[T, ...T] & list.UniqueItems()`, at the field. It is a form of its own beside
those of ADR-049, which stay as they are.

Rejected: a check in Go at the lane parse. The exported schema would then
accept a lane that strike rejects, which
[ADR-017](ADR-017-cross-validation-vectors.md) (amendment 2026-11-20) does not
accept where JSON Schema can state the rule. It can, as `uniqueItems`, and CUE
exports it so. Also rejected: every standard package at once, because then
nothing would show that the contract has begun to use one more.

ADR-049 stands at fourteen revising amendments and takes no further one
([ADR-061](ADR-061-decision-records-and-claims-ledger.md) D3), so this record
replaces its sentence.

**Supersedes, in the amendment of 2026-11-20 to ADR-049:** "The tier check
admits one import from outside the contract, the standard package `struct`"
is read as: "The tier check admits two imports from outside the contract, the
standard packages `list` and `struct`".

Sources: CUE v0.18.0 (`pkg/list/list.go`, `encoding/jsonschema/generate.go`).
