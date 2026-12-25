package mediator

import (
	"crypto/tls"
	"errors"
	"fmt"
	"testing"

	"github.com/istr/strike/internal/transport"
)

// TestRefusedByPolicy checks which failed handshakes count as refused by the
// algorithm policy, with secp384r1 as the one admitted group.
func TestRefusedByPolicy(t *testing.T) {
	notAdmitted := fmt.Errorf("handshake: %w", transport.ErrNotAdmitted)
	other := errors.New("another error")
	offer := func(version uint16, group tls.CurveID) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{SupportedVersions: []uint16{version}, SupportedCurves: []tls.CurveID{group}}
	}
	tests := []struct {
		err   error
		hello *tls.ClientHelloInfo
		name  string
		want  bool
	}{
		{name: "no ClientHello", err: other},
		{name: "suite not admitted", err: notAdmitted, hello: offer(tls.VersionTLS13, tls.CurveP384), want: true},
		{name: "no admitted group", err: other, hello: offer(tls.VersionTLS13, tls.X25519), want: true},
		{name: "admitted group, another cause", err: other, hello: offer(tls.VersionTLS13, tls.CurveP384)},
		{name: "TLS 1.2 alone, no admitted group", err: other, hello: offer(tls.VersionTLS12, tls.X25519)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refusedByPolicy(tt.err, tt.hello, []tls.CurveID{tls.CurveP384}); got != tt.want {
				t.Errorf("refusedByPolicy = %t, want %t", got, tt.want)
			}
		})
	}
}
