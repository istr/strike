// Package front is strike's lane-run control-plane front (ADR-038 D2): a
// single run-level component that terminates the SSH connections of step
// containers, reads the in-band capability token, and hands the one git
// command of a connection to the capsule the token belongs to. Everything else
// a container asks for is refused and closes its connection. It follows the
// bind-then-serve pattern: New binds the host-loopback listener and exposes
// the address (so lane setup can build state that depends on it), and Start
// launches the accept loop as the last setup step. The front holds a flat
// token -> capsule dispatch map (ADR-038 D5): Register records a capsule's
// token, Lookup recovers the capsule. The map is built during the
// single-threaded setup phase and frozen before Start launches the accept
// loop, so it needs no lock.
package front

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/endpoint"
)

// Front is strike's lane-run control-plane front. It is constructed once per
// cmdRun, alongside the ephemeral CA, and closed at lane end.
type Front struct {
	listener net.Listener
	dispatch map[string]*capsule.NetworkCapsule
	config   *ssh.ServerConfig
	addr     netip.AddrPort
	hostKeys []ssh.Signer
}

// New binds the front to a kernel-assigned host-loopback port and returns it
// ready for setup to query Addr; it does not accept connections until Start.
// The address is fixed for the lane run and read back via Addr; a
// configurable bind address is a later staging step (ADR-038 A1). The port is
// kernel-assigned rather than a fixed constant so concurrent lane runs on one
// host do not collide.
//
// hostKeys are the keys the front proves itself with, one per type, as
// GenerateHostKeys returns them. A lane without an ssh peer needs none; without
// a host key every handshake fails. policy is what the front admits from a step
// container (ADR-062 D9); one that does not pass its Check is an error.
func New(ctx context.Context, hostKeys []ssh.Signer, policy endpoint.AlgorithmPolicy) (*Front, error) {
	transportConfig, err := policy.SSHTransportConfig()
	if err != nil {
		return nil, fmt.Errorf("front: %w", err)
	}
	config := &ssh.ServerConfig{
		Config:                  transportConfig,
		PublicKeyAuthAlgorithms: endpoint.WireNames(policy.SSHClientKey),
		NoClientAuth:            true,
	}
	for _, key := range hostKeys {
		config.AddHostKey(key)
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("front: listen: %w", err)
	}
	tcpAddr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		closer.Warn(l, "front listener")
		return nil, fmt.Errorf("front: listener address is %T, want *net.TCPAddr", l.Addr())
	}
	f := &Front{
		addr:     tcpAddr.AddrPort(),
		listener: l,
		dispatch: map[string]*capsule.NetworkCapsule{},
		config:   config,
		hostKeys: hostKeys,
	}
	return f, nil
}

// Addr returns the front's host-loopback listen address, fixed for the lane
// run. Later tracks point declared SSH peers at this address (ADR-038).
func (f *Front) Addr() netip.AddrPort {
	return f.addr
}

// Start launches the accept loop. Call it once, as the last setup step, after
// all lane setup that depends on the front's address (and any future dispatch
// state) is complete: New binds and exposes Addr for setup, Start begins
// accepting. Starting only after setup means the accept goroutine sees fully
// built, frozen setup state without locking. Not safe to call concurrently
// with Close. ctx is the lane-run context, threaded to each session's
// BridgePeer so an upstream resolve or agent dial cancels when the run ends;
// the accept loop itself is bounded by Close, not ctx.
func (f *Front) Start(ctx context.Context) {
	go f.serve(ctx)
}

// Close stops the front by closing the listener, which unblocks the accept
// loop and ends it. cmdRun closes exactly once; idempotency is not required.
func (f *Front) Close() error {
	return f.listener.Close()
}

// Register records token -> c in the dispatch map. Call only during the
// single-threaded setup phase, before Start; the map is frozen by the time
// the accept loop runs, so no lock is taken here or in Lookup -- correctness
// rests on the bind-then-serve ordering (the go in Start happens-after every
// Register). A duplicate token (astronomically unlikely across 256-bit
// values) is an error, not a silent overwrite.
func (f *Front) Register(token string, c *capsule.NetworkCapsule) error {
	if token == "" || c == nil {
		return fmt.Errorf("front: register: empty token or nil capsule")
	}
	if _, dup := f.dispatch[token]; dup {
		return fmt.Errorf("front: register: token collision")
	}
	f.dispatch[token] = c
	return nil
}

// Lookup recovers the capsule a token was issued by. ok is false for an
// unknown or absent token; the terminating server treats that as fail-closed
// (ADR-038 D5). Read only after Start, when the map is frozen; no lock.
func (f *Front) Lookup(token string) (*capsule.NetworkCapsule, bool) {
	c, ok := f.dispatch[token]
	return c, ok
}

// HostKeyPublic returns the public halves of the front's synthetic SSH host
// keys, which seed the container's known_hosts entries for the front.
func (f *Front) HostKeyPublic() []ssh.PublicKey {
	public := make([]ssh.PublicKey, len(f.hostKeys))
	for i, key := range f.hostKeys {
		public[i] = key.PublicKey()
	}
	return public
}

// serve accepts container-facing SSH connections and handles each in a
// goroutine of its own, with the synthetic host keys, none auth (ADR-038 D5),
// and the algorithms of its policy alone (ADR-062 D9). The front never dials
// the peer; the capsule does. The loop ends when Close closes the listener.
func (f *Front) serve(ctx context.Context) {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handleConn(ctx, conn)
	}
}

// handleConn terminates one SSH connection and serves it until it has ended.
func (f *Front) handleConn(ctx context.Context, conn net.Conn) {
	sshConn, channels, globals, hErr := ssh.NewServerConn(conn, f.config)
	if hErr != nil {
		// Handshake failed: sshConn does not own conn, so close it here.
		// Stray probes/keyscans land here and fail closed quietly.
		closer.Warn(conn, "front conn")
		return
	}
	// sshConn owns the underlying conn; closing it closes conn. Do not also
	// close conn, or the second close logs "use of closed network connection".
	defer closer.Warn(sshConn, "front ssh conn")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The front did not initiate this connection (the engine did, via pasta),
	// so it tears it down only to refuse it. After a session that ended
	// normally, run waits for the client to disconnect -- it does once it has
	// the exit-status -- or for pasta to close the inbound when the container
	// is reaped. The deferred close is then a backstop on an already-closed
	// conn. No timer: the container lifecycle bounds the wait.
	c := &connection{conn: sshConn, front: f, cancel: cancel}
	c.run(ctx, channels, globals)
	if c.pending && c.caps == nil {
		log.Printf("WARN   front: refused without a valid token: %s", capsule.SSHRefusalGlobalRequestRefused)
	}
	if c.refused {
		return
	}
	// A client disconnect here (e.g. git's reason-11 "disconnected by user" at
	// clone end) is normal teardown, not a failure; x/crypto/ssh has no
	// exported disconnect type, so match the rendered error.
	if wErr := sshConn.Wait(); wErr != nil &&
		!closer.IsExpectedClose(wErr) &&
		!strings.Contains(wErr.Error(), "ssh: disconnect") {
		log.Printf("WARN   front: conn wait: %v", wErr)
	}
}

// replyReq sends a reply if the request wants one. Errors are logged.
func replyReq(req *ssh.Request, ok bool) {
	if req.WantReply {
		if err := req.Reply(ok, nil); err != nil {
			log.Printf("WARN   front: reply: %v", err)
		}
	}
}
