// Trust anchors for the endpoints strike contacts.
//
// A TLS anchor is one shape: the certificate itself, DER-encoded in standard
// padded base64, with a mode that says how it binds (ADR-056). There is no
// discriminator and nothing to dispatch on -- a cross-implementation reader
// decodes one field and parses it. The system trust store is explicitly not an
// option (deferred per ADR-021); all trust is per-endpoint-declared. The Go
// types are generated; internal/endpoint hand-writes only the certificate
// parse and the known_hosts rendering.
package endpoint

import "github.com/istr/strike/contract/primitive"

// #CertificateMode is how a declared certificate binds. rootca installs it as
// the sole root of a verified chain. leaf installs it as the sole root as well
// and requires the leaf the peer presents to equal it byte for byte, so the
// validity window, the name and the key usage are checked in both modes
// (ADR-056, amendment 2026-12-13).
#CertificateMode: "rootca" | "leaf"

// #Certificate is the TLS server-trust anchor: the certificate a peer is
// permitted to present, or the root of the chain it presents. The type is
// named for the artifact and the field at each declaration site is named for
// the role, exactly as #SSH.knownHosts and #HostKey already divide it.
#Certificate: {
	@go(Certificate)

	// mode defaults to rootca. The default is a CUE default arm rather than a
	// Go-side resolution, so schema.FillLaneJSON materializes it before the
	// decode, the value is concrete on the attest wire, and a verifier reading
	// contract/ alone learns what an absent field meant (ADR-056 amendment
	// 2026-09-06).
	mode: *"rootca" | #CertificateMode @go(Mode,type=CertificateMode)
	// cert is the base64-encoded DER certificate body (no PEM armor), the same
	// primitive and the same discipline #HostKey.key carries for SSH.
	cert: primitive.#Base64 @go(Cert)
}

// #HostKeyType is the type an SSH host key carries in its blob: the type a
// lane declares for a host key, and the type of the key the control plane
// observed on the wire (ADR-038, amendment 2026-12-20; ADR-062 D4). It is a
// type of a key, not a signature algorithm: an RSA key has the type ssh-rsa
// whatever it signs with.
#HostKeyType: "ssh-ed25519" | "ssh-rsa" |
	"ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" |
	"ssh-mldsa-44" | "ssh-mldsa-65" | "ssh-mldsa-87" | "ssh-mldsa44-ed25519"

// SSH server-trust anchor: a host key, one OpenSSH known_hosts line decomposed
// into typed fields. The trust anchor for an SSH endpoint is the set of host
// keys the server is permitted to present.
#HostKey: {
	@go(HostKey)
	keyType: #HostKeyType
	// key is the base64-encoded public key body (no PEM armor).
	key: primitive.#Base64 @go(Key)
}
