package primitive_test

import (
	"net/netip"
	"testing"

	"github.com/istr/strike/internal/primitive"
)

// TestIPFromAddr pins that one address has one literal: an IPv4 address in
// its IPv4-mapped IPv6 form renders as the IPv4 literal, and every literal
// IPFromAddr renders is canonical by Addr.
func TestIPFromAddr(t *testing.T) {
	tests := []struct {
		name string
		in   netip.Addr
		want primitive.IP
	}{
		{name: "ipv4", in: netip.MustParseAddr("192.0.2.1"), want: "192.0.2.1"},
		{name: "ipv4-mapped ipv6", in: netip.MustParseAddr("::ffff:192.0.2.1"), want: "192.0.2.1"},
		{name: "ipv6", in: netip.MustParseAddr("2001:db8::1"), want: "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := primitive.IPFromAddr(tt.in)
			if got != tt.want {
				t.Errorf("IPFromAddr(%v) = %q, want %q", tt.in, got, tt.want)
			}
			if _, err := got.Addr(); err != nil {
				t.Errorf("Addr() of %q: %v", got, err)
			}
		})
	}
}
