package endpoint

import "github.com/istr/strike/contract/primitive"

// #ObservedTLSServer is the server identity the control plane observes on a
// TLS connection: the SHA-256 fingerprint of the leaf certificate the server
// presented. The observed peer, the resolver record and the engine embed it
// (ADR-030, amendment 2026-12-13).
#ObservedTLSServer: {
	serverCertFingerprint: primitive.#Digest
}
