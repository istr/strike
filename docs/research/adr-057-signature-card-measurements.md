# ADR-057: Signature Card Measurements on the Workstation

Measured on 2026-12-06 and 2026-12-07 with the operator's D-Trust test
card and two card readers. The record answers the card and reader layer
of two delegate spikes [ADR-057](../ADR-057-release-authorization-two-signatures.md)
lists: "the test-card certificate (EKU, keyUsage, subject, chain, batch
counter, PIN-pad)" and, in part, "the sidecar, agent and PKCS#11 path on
the endpoint with the operator's reader". Everything below ran directly on
the operator's Linux workstation. No sidecar image, no agent image and no
container took part, so the container half of the second spike is still
open.

## TL;DR

- The PIN-pad premise of ADR-057 D9 holds with the cyberJack RFID komfort
  at firmware 2.0.50 and OpenSC 0.27.1: the reader runs PACE with the CAN,
  the secure channel ends in the reader, and the Signature PIN is entered
  on the reader's pad and never reaches the host. A wrong PIN on the pad
  lowered the card's retry counter, a correct one reset it, so the card
  checks the pad PIN.
- Through the pad, each signature took one PIN entry. The signature
  verified with OpenSSL against the card's leaf certificate.
- With the reader's firmware before the update, reader-side PACE failed.
  OpenSC, its configuration and the card were the same in the failing and
  the working runs.
- A CCID reader without PACE (SCM SPR 532) cannot keep the PIN off the
  host: OpenSC then runs PACE in software, and the card discards a VERIFY
  built by the reader's pad outside that channel. That reader works only
  with the PIN typed on the keyboard.
- OpenSC 0.27.1 offers only `CKM_ECDSA_SHA1` to `CKM_ECDSA_SHA512` for this
  card, not raw `CKM_ECDSA`.

## Setup

| Item       | Value                                                            |
| ---------- | ---------------------------------------------------------------- |
| Card       | D-TRUST Card 5.1 M100 ECC test card, CardOS V6.0 2021             |
| ATR        | `3B D2 18 00 81 31 FE 58 CB 01 16` (same for 5.1 and 5.4)         |
| Reader A   | REINER SCT cyberJack RFID komfort, reader id DESCTCJRFK V2.0      |
| Reader A   | firmware (RF-OS) 2.0.50 after the update; Secoder 2 V2.2 Rev. 0   |
| Reader B   | SCM Microsystems SPR 532, CCID, PIN pad, no PACE                  |
| Host       | Debian trixie based workstation without systemd                  |
| OpenSC     | 0.27.1, the Debian forky package (0.27.1-3) rebuilt on trixie    |
| OpenPACE   | Debian trixie `libeac3`, linked by `libopensc`                   |
| PC/SC      | Debian trixie `pcscd`, `libifd-cyberjack6` 3.99.5final.sp17, `libccid` |

Debian trixie ships OpenSC 0.26.1, which has no D-Trust 5.x support.
OpenSC 0.27.0 added it. `opensc-tool -n` identifies the card as
`D-TRUST Card 5.1 M100 ECC 2cc` on both readers.

The reader's menu shows the firmware as "cyberJack RF-OS Version 2.0"
without a build number; the build number before the update was not
recorded. D-Trust names 2.0.47 as the minimum for the 5.x cards. The update
needs the maker's update tool, which does not run on Linux.

## PACE

The card's EF.CardAccess offers one PACE protocol:
`id-PACE-ECDH-GM-AES-256` (OID 0.4.0.127.0.7.2.2.4.2.4), version 2,
standardized domain parameter 12. Every operation, status queries
included, needs PACE with the CAN printed on the card.

Reader A, firmware before the update, PACE in the reader (OpenSC default):

- `pcsc_perform_pace` fails with -1213 "Unknown data received from card"
  after about 155 ms; the reader does not prompt for the CAN.
- In OpenSC 0.27.1 this error comes from `transform_pace_output` in
  `reader-pcsc.c` when the reader's answer is shorter than its length
  fields claim. The raw answer was not captured.

Reader A, firmware before the update, `enable_pace = false` (OpenSC runs
PACE in software):

```text
> 00 22 C1 A4 0F 80 0A 04 00 7F 00 07 02 02 04 02 04 83 01 02
< 90 00
> 10 86 00 00 02 7C 00 00
< 6A 81
```

The same APDUs succeed on reader B, so the 6A81 most likely comes from
reader A filtering host-driven PACE commands. This is an inference, and
this path was not measured again after the update.

Reader A, firmware 2.0.50, raw PC/SC without OpenSC (PC/SC Part 10
Amendment 1, `FEATURE_EXECUTE_PACE`, control code `0x42000DCC`):

- GetReaderPACECapabilities: result `00000000`, capabilities `0x70`.
- EstablishPACEChannel with PinID `02` (CAN), no CHAT, no certificate
  description: result `00000000`, MSE:Set AT status `90 00`, EF.CardAccess
  (22 bytes) as above, empty CARcurr and CARprev, IDicc of 32 bytes; 68
  bytes in all, length fields consistent.
- The same result with the CAN entered on the reader's pad and with the
  CAN passed by the host.

Reader A, firmware 2.0.50, OpenSC with its default configuration
(`enable_pace = 1`, `enable_pinpad = 1`): `perform_pace` succeeds in about
2 s with the cached CAN, and `dtrust-tool -s` reports both PINs usable.

Reader B: software PACE succeeds, and the CAN is cached under
`~/.cache/opensc/`.

Reader A showed a related lack of transparency before: it silently drops
APDU data beyond about 1014 bytes (OpenSC issue 2514).

## Commissioning

Done on reader B with the PIN typed on the keyboard (`enable_pinpad =
false`):

1. `dtrust-tool -u` unlocked the Authentication PIN, then failed on the
   Signature PIN with "Error verifying Transport PIN: Not allowed", without
   a remaining-tries count.
2. After the card was reinserted, a second `dtrust-tool -u` skipped the
   Authentication PIN and unlocked the Signature PIN with the same
   transport PIN.
3. `dtrust-tool -s` afterwards: both PINs usable, three tries left each.

Two defects of `dtrust-tool` 0.27.1 showed on the way:

- `--check` sends the Signature PIN's GET DATA with the same reference as
  the Authentication PIN's (`80 CA 00 0C` both times). After step 1 it
  reported the Signature transport protection as broken, while `-u` in
  step 2 reported it intact and then unlocked it.
- The status query of the transport PINs and the PUK fails in every
  state: "Data object not found" after software PACE, "Not allowed" after
  PACE in the reader.

## PIN entry

| Reader | PACE     | PIN entry | Result                                        |
| ------ | -------- | --------- | --------------------------------------------- |
| A, old firmware | in the reader | -- | fails before PIN entry (PACE)        |
| A, 2.0.50 | in the reader | reader's pad | works, one entry per signature    |
| B      | software | keyboard  | works, two entries per signature              |
| B      | software | reader's pad | `C_Login` fails with `CKR_USER_NOT_LOGGED_IN` |

Reader A, firmware 2.0.50: the debug log shows a PC/SC v2 pinpad block for
the PIN, no VERIFY carrying PIN bytes, and the context-specific login
running through the same path. Negative control: one wrong PIN on the pad
left the Signature PIN with two tries; the next correct entry restored
three.

Reader B with the pad: the PIN was entered correctly, and the retry
counter stayed at three, so the card discarded the command without
checking the PIN. After software PACE only the host holds the session
keys; the reader builds the VERIFY itself, outside the secure messaging
channel. A CCID reader cannot wrap it, so this path cannot work.

## PKCS#11 view

`opensc-pkcs11.so` exposes two slots, "Signature-PIN" and
"Authentication-PIN", both with PIN length 8 to 8.

Signature slot objects:

| Object                              | Label                              |
| ----------------------------------- | ---------------------------------- |
| Private key, EC, usage sign and non-repudiation, always authenticate | `Signaturschluessel` |
| Leaf certificate                    | `Signaturzertifikat`               |
| Issuing CA certificate              | `CA-Zertifikat fuer Signatur`      |
| Root CA certificate                 | `Root-CA-Zertifikat fuer Signatur` |
| One public key per certificate      | as the certificate                 |

All seven objects share `CKA_ID` 0x02. A PKCS#11 URI with `id=%02` alone is
ambiguous; a signer selects the private key by class and label and the
leaf certificate by label.

The private key carries `CKA_ALWAYS_AUTHENTICATE`: each signature needs a
context-specific login. With the PIN typed on the keyboard this took a
second PIN entry per signature; with reader A's pad, one entry per
signature covered both logins.

Mechanisms of the signature slot: `ECDSA-SHA1`, `ECDSA-SHA224`,
`ECDSA-SHA256`, `ECDSA-SHA384`, `ECDSA-SHA512` (sign, verify), and
`ECDH1-DERIVE`, `ECDH1-COFACTOR-DERIVE`, all with key size 384. Raw
`CKM_ECDSA` is missing; OpenSC added it for D-Trust ECC cards after
0.27.1 (OpenSC issue 3932). OpenSSH's PKCS#11 provider signs EC keys with
raw `CKM_ECDSA` (not measured here), so the SSH agent path of ADR-057 D9
needs an OpenSC build with that change.

## Signature

```sh
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
  --slot 0 --login --sign -m ECDSA-SHA384 --id 02 -i msg -o sig.bin
```

- The signature is 96 bytes, raw `r || s`.
- After conversion to DER, `openssl dgst -sha384 -verify` with the public
  key of the leaf certificate (read from the card by label) printed
  `Verified OK`, for a signature made on reader B with the keyboard and for
  one made on reader A with the pad.

## Test-card certificate

| Field   | Value                                                          |
| ------- | -------------------------------------------------------------- |
| Subject | C, O `Testorganisation`, OU `For testing purposes only!`, CN, GN, SN, serialNumber (an application number) |
| Issuer  | `D-TRUST Test PU CA 2-21-1 2021`, organizationIdentifier `NTRDE-HRB74346` |
| Root    | `D-TRUST Root Test PU CA 2 2021`                               |
| Key     | EC, secp384r1, on leaf, issuing CA and root                    |

The test chain differs from the production chain ADR-057 names (D-TRUST
CA 2-21-1 2021 under Root CA 2 2021) by the "Test PU" names. EKU and
keyUsage of the leaf were not read in this session.

## Open

- EKU and keyUsage of the leaf certificate (`openssl x509 -text`).
- Whether the card's batch counter allows more than one signature per
  PIN entry through any interface.
- Whether OpenSSH's PKCS#11 provider serves a key with
  `CKA_ALWAYS_AUTHENTICATE` inside `ssh-agent`, and whether its
  context-specific login goes to reader A's pad.
- Whether pcscd and reader A's pad prompts work when the PKCS#11 client
  runs in a container that reaches the host's pcscd socket, and in a pcscd
  sidecar that holds the USB device.

## Sources

- OpenSC issue 2514 (cyberJack RFID komfort APDU limit):
  https://github.com/OpenSC/OpenSC/issues/2514
- OpenSC issue 3131 (D-Trust Card 5.1 support):
  https://github.com/OpenSC/OpenSC/issues/3131
- OpenSC issue 3932 (missing `CKM_ECDSA` for D-Trust ECC cards):
  https://github.com/OpenSC/OpenSC/issues/3932
- D-Trust card activation page (reader firmware minimum):
  https://www.d-trust.net/de/inbetriebnahme-karten

## Addendum 2026-12-07: the OpenSSH agent

Measured after the record above, on reader A at firmware 2.0.50 with
OpenSC 0.27.1, the card inserted, and the OpenSSH `ssh-agent` installed on
the workstation, started in the foreground with debug output:

```sh
ssh-agent -d -a <socket>
SSH_AUTH_SOCK=<socket> ssh-add -s /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
```

- `ssh-add` asked "Enter passphrase for PKCS#11"; the answer was empty, so
  that the reader's pad would take the PIN.
- OpenSC established PACE with the cached CAN and returned the token
  information of both slots, flags `0x50c`, which include
  `CKF_PROTECTED_AUTHENTICATION_PATH`.
- The agent's PKCS#11 helper logged "pin required" once per slot, opened
  no session, called no `C_Login`, and ended with "provider ... returned no
  keys". `ssh-add` reported "agent refused operation".
- Reader A showed no PIN prompt.

The OpenSSH source explains this (read at tag `V_10_0_P1` and at master
commit `0b7ebf7` of 2026-12-06; the two agree):

- `ssh-agent.c` and `ssh-pkcs11-helper.c` call `pkcs11_init(0)`: the agent
  side of PKCS#11 is never interactive.
- `pkcs11_open_session` returns "pin required" before `C_OpenSession` when
  the token requires a login and the PIN is empty.
- `pkcs11_login_slot` defers the PIN to the reader keypad only when
  interactive; otherwise it fails with "need pin entry on reader keypad".
- For a key with `CKA_ALWAYS_AUTHENTICATE`, the signing path calls
  `pkcs11_login` with `CKU_CONTEXT_SPECIFIC` before each signature, which
  ends in `pkcs11_login_slot` and fails the same way.

So the OpenSSH agent cannot take the PIN from the reader's pad. Red Hat
Bugzilla 1609055 (https://bugzilla.redhat.com/show_bug.cgi?id=1609055)
names the same limit: the agent protocol has no message to ask the client
for a PIN; the bug is closed WONTFIX. A PIN typed into `ssh-add` would pass
through software, and by the source above the context-specific login
before each signature would still fail (read, not measured).

Two OpenSC details from its 0.27.1 source:

- With `pin_cache_ignore_user_consent = true`, OpenSC reports
  `CKA_ALWAYS_AUTHENTICATE` as false. That would remove the
  context-specific login, not the "pin required" refusal.
- OpenSC uses the reader's pad only for an empty PIN. A PIN given to
  `ssh-add`, a placeholder included, is sent to the card as the PIN, and a
  wrong one costs a try.

This rules out OpenSSH's agent implementation, not the SSH agent protocol:
an agent that speaks the protocol and logs in through PKCS#11 with an
empty PIN, so that the reader's pad takes it, is not excluded by these
findings. This answers the open question on the OpenSSH agent above. The
OpenSC gap on raw `CKM_ECDSA` matters only for a signer that hashes the
data itself.
