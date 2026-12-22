package capsule

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/transport"
)

// defaultSSHPort is the upstream port the capsule dials when an SSH
// target host carries no explicit port.
const defaultSSHPort uint16 = 22

// SSHTarget is one SSH peer the capsule connects to: the declared upstream
// host (added to the resolver allowlist and resolved via the DoT resolver,
// the port suffix being the upstream port, default 22) and the peer's
// declared host keys. HostKeys are the lane's known_hosts entries for this
// peer ("<keyType> <base64>" lines, no host prefix); the capsule pins them
// when it dials the peer (the front, not the container, now validates the
// peer -- ADR-038 D5, left-to-right dialing).
type SSHTarget struct {
	Host     primitive.Host
	HostKeys []string
	Port     uint16 // upstream SSH port; 0 means use defaultSSHPort
}

// SSHAlgorithms are the algorithms an SSH connection negotiated in its first
// key exchange, by their names on the wire. A later key exchange is not
// recorded.
type SSHAlgorithms struct {
	KeyExchange    string
	HostKey        string // signature algorithm of the host key, e.g. "rsa-sha2-512" for a key of type "ssh-rsa"
	ClientToServer SSHDirection
	ServerToClient SSHDirection
}

// SSHDirection holds the algorithms of one direction of an SSH connection. An
// AEAD cipher authenticates on its own and negotiates no MAC.
type SSHDirection struct {
	Cipher string
	MAC    string `json:",omitempty"`
}

// SSHConnectionRecord captures one connection attempt to an SSH peer, or, with
// DecisionDenied, the refusal of a connection of the container (RecordRefusal).
// One connection of a container leaves at most one record of each kind. The
// front terminates the SSH of the container and the capsule opens its own
// connection to the peer, so the record holds what the capsule observed as the
// client (ADR-038 D7): the upstream IPs resolved for the peer and the one
// dialed, the command it renders, and, on DecisionAllowed only, the validated
// host key (the key the server presented that matched the declared known_hosts
// anchor, ADR-024) and the negotiated algorithms. Command and Algorithms reach
// the step record, not the attestation.
type SSHConnectionRecord struct {
	Time               clock.Time
	Dialed             netip.Addr           // address the upstream dial connected to
	Command            *GitCommand          `json:",omitempty"` // command rendered for the peer
	Algorithms         *SSHAlgorithms       `json:",omitempty"` // set on DecisionAllowed
	Host               string               // declared upstream host (no port)
	HostKeyFingerprint primitive.Digest     // "sha256:<hex>" of the validated host key; set on DecisionAllowed
	HostKeyType        endpoint.HostKeyType // type of the validated host key, e.g. "ssh-ed25519"; set on DecisionAllowed
	Refusal            SSHRefusal           `json:",omitempty"` // set on DecisionDenied, with Time, Host and Port alone
	Err                string
	Decision           mediator.Decision
	Resolved           []netip.Addr // upstream IPs from the DoT lookup
	Port               uint16
}

// sshForwarder holds the per-SSH-peer state the capsule needs to dial that
// peer on behalf of the front (ADR-038 D5): the resolved upstream host and
// port, the lane dialer it resolves the peer through, the live outbound
// clients, and the connection records. It no longer relays raw TCP -- the
// front terminates SSH and the capsule re-originates via BridgePeer. Only
// the resolve half of the dialer is used: the SSH hop is verified by
// known-hosts pinning, not by TLS. (Name retained pending the naming
// consistency pass.)
type sshForwarder struct {
	dialer  *transport.Dialer
	stepID  string
	host    string
	clients map[*ssh.Client]struct{}
	records []SSHConnectionRecord
	mu      sync.Mutex
	port    uint16
}

// newSSHForwarder constructs a forwarder for one SSH target.
func newSSHForwarder(stepID string, t SSHTarget, dialer *transport.Dialer) (*sshForwarder, error) {
	if dialer == nil {
		return nil, errors.New("capsule: sshforward dialer must not be nil")
	}
	if t.Host == "" {
		return nil, fmt.Errorf("capsule: sshforward empty host in %q", t.Host)
	}
	port := t.Port
	if port == 0 {
		port = defaultSSHPort
	}
	return &sshForwarder{
		stepID: stepID,
		host:   t.Host.String(),
		port:   port,
		dialer: dialer,
	}, nil
}

func (f *sshForwarder) record(rec SSHConnectionRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, rec)
}

// Records returns a snapshot of this forwarder's records.
func (f *sshForwarder) Records() []SSHConnectionRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]SSHConnectionRecord, len(f.records))
	copy(out, f.records)
	return out
}

// trackClient registers a live outbound SSH client this forwarder opened to
// its peer, so closeClients can force it shut when the step's container is
// reaped (ADR-038 D5: the capsule closes the connections it initiated).
func (f *sshForwarder) trackClient(c *ssh.Client) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clients == nil {
		f.clients = make(map[*ssh.Client]struct{})
	}
	f.clients[c] = struct{}{}
}

// untrackClient removes a client that closed on its own (normal bridge
// completion). Safe after closeClients cleared the set (delete on a nil map is
// a no-op).
func (f *sshForwarder) untrackClient(c *ssh.Client) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.clients, c)
}

// closeClients force-closes every still-open outbound client. Snapshots under
// the lock, then closes outside it (Close may block; do not hold mu across
// it). Closing a client unblocks any spliceSSH stuck on the upstream
// session.Wait. Idempotent.
func (f *sshForwarder) closeClients() {
	f.mu.Lock()
	clients := make([]*ssh.Client, 0, len(f.clients))
	for c := range f.clients {
		clients = append(clients, c)
	}
	f.clients = nil
	f.mu.Unlock()
	for _, c := range clients {
		closer.Warn(c, "capsule upstream conn (forced on reap)")
	}
}
