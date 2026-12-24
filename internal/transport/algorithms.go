package transport

import (
	"crypto/tls"
	"fmt"
	"slices"

	"github.com/istr/strike/internal/endpoint"
)

// TLSConfig returns the configuration every TLS connection of strike starts
// from: it admits the suites and groups of the contract (ADR-062 D2) and checks
// what a handshake negotiated against them (ADR-062 D7). Its minimum is TLS 1.2;
// a controlled hop raises it to 1.3 (ADR-032). The caller adds its anchor or its
// certificate and leaves VerifyConnection alone; makeLeafVerifier, which sets
// it, calls checkAlgorithms itself.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CipherSuites:     suiteIDs(endpoint.WireNames(endpoint.TLS12CipherSuiteOrder())),
		CurvePreferences: groupIDs(endpoint.TLSGroupOrder()),
		VerifyConnection: checkAlgorithms,
	}
}

// checkAlgorithms refuses a handshake whose negotiated suite or group the
// contract does not admit. crypto/tls takes no list of TLS 1.3 suites, so this
// check is the only bound on them. crypto/tls calls it in every handshake,
// resumed ones included.
func checkAlgorithms(state tls.ConnectionState) error {
	suites := endpoint.WireNames(endpoint.TLS13CipherSuiteOrder())
	if state.Version < tls.VersionTLS13 {
		suites = endpoint.WireNames(endpoint.TLS12CipherSuiteOrder())
	}
	if suite := tls.CipherSuiteName(state.CipherSuite); !slices.Contains(suites, suite) {
		return fmt.Errorf("transport: the negotiated cipher suite %s is not admitted", suite)
	}
	if state.Version < tls.VersionTLS13 && state.CurveID == 0 {
		// A client learns the group of a full TLS 1.2 handshake only after this
		// call, and crypto/tls then refuses a group the client did not offer.
		return nil
	}
	if !slices.Contains(groupIDs(endpoint.TLSGroupOrder()), state.CurveID) {
		return fmt.Errorf("transport: the negotiated group %s is not admitted", state.CurveID)
	}
	return nil
}

// suiteIDs returns the ids of the named suites. A name crypto/tls does not list
// among its secure suites adds none.
func suiteIDs(names []string) []uint16 {
	ids := make([]uint16, 0, len(names))
	for _, suite := range tls.CipherSuites() {
		if slices.Contains(names, suite.Name) {
			ids = append(ids, suite.ID)
		}
	}
	return ids
}

// groupIDs returns the ids of groups, in their order.
func groupIDs(groups []endpoint.TLSGroup) []tls.CurveID {
	ids := make([]tls.CurveID, len(groups))
	for i, group := range groups {
		ids[i] = groupID(group)
	}
	return ids
}

// groupID returns the id of group, and zero, which crypto/tls implements as no
// group, for a value outside the contract.
func groupID(group endpoint.TLSGroup) tls.CurveID {
	switch group {
	case endpoint.TLSGroupSecP384r1MLKEM1024:
		return tls.SecP384r1MLKEM1024
	case endpoint.TLSGroupSecP256r1MLKEM768:
		return tls.SecP256r1MLKEM768
	case endpoint.TLSGroupX25519MLKEM768:
		return tls.X25519MLKEM768
	case endpoint.TLSGroupSecp384r1:
		return tls.CurveP384
	case endpoint.TLSGroupSecp521r1:
		return tls.CurveP521
	case endpoint.TLSGroupSecp256r1:
		return tls.CurveP256
	case endpoint.TLSGroupX25519:
		return tls.X25519
	}
	return 0
}
