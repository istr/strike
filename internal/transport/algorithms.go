package transport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/istr/strike/internal/endpoint"
)

// ErrNotAdmitted is the error of a handshake that negotiated a cipher suite or a
// group outside the algorithm policy. The error of the handshake wraps it, names
// the value and, where a lane narrows the set, the field of the lane.
var ErrNotAdmitted = errors.New("is not admitted")

// TLSConfig returns the configuration every TLS connection of strike starts
// from: it admits the suites and groups of policy (ADR-062 D2) and checks what a
// handshake negotiated against them (ADR-062 D7). Its minimum is TLS 1.2; a
// controlled hop raises it to 1.3 (ADR-032). The caller adds its anchor or its
// certificate; a caller with a VerifyConnection callback of its own calls the
// one it replaces. A policy that does not pass its Check is an error.
func TLSConfig(policy endpoint.AlgorithmPolicy) (*tls.Config, error) {
	if err := policy.Check(); err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	return tlsConfig(policy), nil
}

// tlsConfig is TLSConfig for a policy that has passed its Check.
func tlsConfig(policy endpoint.AlgorithmPolicy) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CipherSuites:     suiteIDs(endpoint.WireNames(policy.TLS12CipherSuite)),
		CurvePreferences: groupIDs(policy.TLSGroup),
		VerifyConnection: checkAlgorithms(policy),
	}
}

// checkAlgorithms returns a VerifyConnection callback that refuses a handshake
// whose negotiated suite or group policy does not admit. crypto/tls takes no
// list of TLS 1.3 suites, so this check is the only bound on them. crypto/tls
// calls it in every handshake, resumed ones included.
func checkAlgorithms(policy endpoint.AlgorithmPolicy) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		suites, all, field := endpoint.WireNames(policy.TLS13CipherSuite), len(endpoint.TLS13CipherSuiteOrder()), "tls13CipherSuite"
		if state.Version < tls.VersionTLS13 {
			suites, all, field = endpoint.WireNames(policy.TLS12CipherSuite), len(endpoint.TLS12CipherSuiteOrder()), "tls12CipherSuite"
		}
		if suite := tls.CipherSuiteName(state.CipherSuite); !slices.Contains(suites, suite) {
			return notAdmitted("cipher suite "+suite, field, len(suites) < all)
		}
		if state.Version < tls.VersionTLS13 && state.CurveID == 0 {
			// A client learns the group of a full TLS 1.2 handshake only after this
			// call, and crypto/tls then refuses a group the client did not offer.
			return nil
		}
		if !slices.Contains(groupIDs(policy.TLSGroup), state.CurveID) {
			return notAdmitted("group "+state.CurveID.String(), "group", len(policy.TLSGroup) < len(endpoint.TLSGroupOrder()))
		}
		return nil
	}
}

// notAdmitted returns the error of a handshake that negotiated value, which its
// set does not hold. narrowed says that a lane narrows the set, and field is the
// field of algorithm.tls it does that with.
func notAdmitted(value, field string, narrowed bool) error {
	if narrowed {
		return fmt.Errorf("transport: the negotiated %s %w: the lane narrows the set with algorithm.tls.%s", value, ErrNotAdmitted, field)
	}
	return fmt.Errorf("transport: the negotiated %s %w", value, ErrNotAdmitted)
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

// OnClientHello makes config, of a server, call keep with what each client
// offers, before the handshake selects a suite, a group or a certificate.
func OnClientHello(config *tls.Config, keep func(*tls.ClientHelloInfo)) {
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		keep(hello)
		return nil, nil
	}
}
