// Package capsule aggregates the per-step network components: the
// allowlist DNS resolver, the TLS mediator, the per-SSH-peer bridge
// holders the front dials through (ADR-038 D5), and the pasta egress
// filter argument list. A NetworkCapsule represents one step's bundled
// lifecycle.
//
// Architectural decisions: see docs/ADR-028-step-container-egress-mediation.md,
// "Decision" (NetworkCapsule aggregate) and "Universal mediation, no escape
// hatches" (universal capsule; no network-mode switch), and
// docs/ADR-038-protocol-mediated-ssh.md for SSH peers.
package capsule

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sync/errgroup"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/copier"
	"github.com/istr/strike/internal/egress"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/resolver"
	"github.com/istr/strike/internal/transport"
)

const (
	// resolverPort and mediatorPort are the ports the container
	// sees: standard DNS (53) and HTTPS (443). pasta's -T/-U forwards
	// remap them to the kernel-assigned host ports Start binds.
	resolverPort uint16 = 53
	mediatorPort uint16 = 443
)

// loopbackV4 is the address every step's resolver and mediator listen
// on and the container reaches. pasta -T/-U forward the container's
// 53/443 to the step's kernel-assigned host ports, so per-step
// distinctness lives in the port, not the address. Each step has its own netns, so the
// shared loopback never collides.
var loopbackV4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// Records aggregates the per-step records the capsule collects: DNS
// queries, mediated TLS connections, and SSH connections with the
// refusals of the front. The deploy attestation seals the peers of the
// allowed connections, one entry per peer (ADR-028, amendment
// 2026-12-13; ADR-038 D7).
type Records struct {
	DNS         []resolver.QueryRecord
	Connections []mediator.ConnectionRecord
	SSH         []SSHConnectionRecord
}

// ErrCapsuleClosed is returned by Start and BridgePeer after Stop.
var ErrCapsuleClosed = errors.New("capsule: closed")

// NetworkCapsule is a per-step network aggregate.
//
// Lifecycle: New -> Start -> (container runs) -> Stop -> Records.
// The capsule does not own the container; the executor runs it.
//
// Concurrency: Start and Stop are mutually exclusive via an
// internal mutex. The underlying resolver and mediator handle
// concurrent queries/connections themselves.
type NetworkCapsule struct {
	resolverUDP net.PacketConn
	mediatorTCP net.Listener
	resolverTCP net.Listener
	mediator    *mediator.Mediator
	ca          *transport.EphemeralCA
	resolver    *resolver.Resolver
	serveGroup  *errgroup.Group
	serveCancel context.CancelFunc
	stepID      string
	agentSock   string
	pastaArgs   []string
	sshForwards []*sshForwarder
	sshPins     [][]ssh.PublicKey
	sshTokens   []string
	frontPort   uint16
	state       capsuleState
	mu          sync.Mutex
}

type capsuleState int

const (
	stateNew capsuleState = iota
	stateStarted
	stateStopped
)

// New constructs a NetworkCapsule for one step.
//
//   - stepID identifies the step in records and logs.
//   - peers enumerates the HTTPS peers the step may reach. Their
//     hosts become the resolver's allowlist; their full trust
//     configs become the mediator's peer map.
//   - sshTargets enumerates the SSH peers the step may reach. Their
//     hosts join the resolver's allowlist.
//   - frontHostPort is the host port of the SSH front, which the
//     container reaches on port 22 (ADR-038 D5). Required when
//     sshTargets is not empty.
//   - agentSock is the host ssh-agent socket the SSH peers
//     authenticate through, read once when the run started
//     (ADR-038 D3). Required when sshTargets is not empty.
//   - ca is the lane-wide ephemeral CA, shared across all
//     capsules in the lane run. Not owned; the caller manages
//     CA.Close.
//   - dialer resolves and dials declared peers via the lane's DoT
//     resolver. Must be non-nil.
func New(
	stepID string,
	peers []mediator.PeerTrust,
	sshTargets []SSHTarget,
	frontHostPort uint16,
	agentSock string,
	ca *transport.EphemeralCA,
	dialer *transport.Dialer,
) (*NetworkCapsule, error) {
	if err := validateNewArgs(stepID, sshTargets, frontHostPort, agentSock, ca, dialer); err != nil {
		return nil, err
	}

	allowlist := make([]primitive.Host, 0, len(peers)+len(sshTargets))
	for _, p := range peers {
		allowlist = append(allowlist, p.Address.Host)
	}
	for _, t := range sshTargets {
		allowlist = append(allowlist, t.Host)
	}

	res, err := resolver.New(stepID, allowlist, loopbackV4)
	if err != nil {
		return nil, fmt.Errorf("capsule: resolver: %w", err)
	}
	med, err := mediator.New(stepID, peers, ca, dialer)
	if err != nil {
		return nil, fmt.Errorf("capsule: mediator: %w", err)
	}

	forwarders := make([]*sshForwarder, len(sshTargets))
	sshTokens := make([]string, len(sshTargets))
	sshPins := make([][]ssh.PublicKey, len(sshTargets))
	for k, t := range sshTargets {
		fwd, fErr := newSSHForwarder(stepID, t, dialer)
		if fErr != nil {
			return nil, fmt.Errorf("capsule: ssh forwarder: %w", fErr)
		}
		forwarders[k] = fwd
		tok, tErr := mintToken()
		if tErr != nil {
			return nil, fmt.Errorf("capsule: ssh token: %w", tErr)
		}
		sshTokens[k] = tok
		pins, pErr := parseHostKeys(t.HostKeys)
		if pErr != nil {
			return nil, fmt.Errorf("capsule: ssh host keys for %q: %w", t.Host, pErr)
		}
		sshPins[k] = pins
	}

	return &NetworkCapsule{
		stepID:      stepID,
		agentSock:   agentSock,
		frontPort:   frontForwardPort(sshTargets, frontHostPort),
		resolver:    res,
		mediator:    med,
		sshForwards: forwarders,
		sshPins:     sshPins,
		sshTokens:   sshTokens,
		ca:          ca,
		state:       stateNew,
	}, nil
}

func validateNewArgs(stepID string, sshTargets []SSHTarget, frontHostPort uint16, agentSock string, ca *transport.EphemeralCA, dialer *transport.Dialer) error {
	if stepID == "" {
		return errors.New("capsule: stepID must not be empty")
	}
	if ca == nil {
		return errors.New("capsule: ca must not be nil")
	}
	if dialer == nil {
		return errors.New("capsule: dialer must not be nil")
	}
	if len(sshTargets) > 0 && frontHostPort == 0 {
		return errors.New("capsule: ssh targets require a front host port")
	}
	if len(sshTargets) > 0 && agentSock == "" {
		return errors.New("capsule: ssh targets require an agent socket")
	}
	return nil
}

// frontForwardPort returns the front host port to forward into the container,
// or 0 when the capsule has no SSH peers (no SSH path to the front needed).
func frontForwardPort(sshTargets []SSHTarget, frontHostPort uint16) uint16 {
	if len(sshTargets) == 0 {
		return 0
	}
	return frontHostPort
}

// mintToken returns a 256-bit capability token, hex-encoded (64 lowercase
// hex chars: a safe ssh_config SetEnv value, no quoting).
func mintToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// SSHConfig renders the byte-deterministic ssh_config for this capsule's SSH
// peers: one Host block per peer, sorted by host, each setting SetEnv
// STRIKE_PEER=<token> (the ADR-038 D5 routing capability by which the front
// recovers this capsule and peer). No Port directive is emitted: the
// container's SSH client uses the default port 22, which pasta forwards to
// the front. Returns nil when the capsule has no SSH peers.
func (c *NetworkCapsule) SSHConfig() []byte {
	if len(c.sshForwards) == 0 {
		return nil
	}
	type block struct {
		host  string
		token string
	}
	blocks := make([]block, len(c.sshForwards))
	for k := range c.sshForwards {
		blocks[k] = block{
			host:  c.sshForwards[k].host,
			token: c.sshTokens[k],
		}
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].host < blocks[j].host })

	var buf bytes.Buffer
	for _, b := range blocks {
		buf.WriteString("Host ")
		buf.WriteString(b.host)
		buf.WriteByte('\n')
		buf.WriteString("    SetEnv STRIKE_PEER=")
		buf.WriteString(b.token)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// Tokens returns a copy of this capsule's per-peer capability tokens, for the
// caller to register token -> capsule in the front's dispatch map.
func (c *NetworkCapsule) Tokens() []string {
	out := make([]string, len(c.sshTokens))
	copy(out, c.sshTokens)
	return out
}

// PastaArgs returns a copy of the pasta options for this step. The
// forwards name the ports Start bound, so it is empty before Start.
func (c *NetworkCapsule) PastaArgs() []string {
	out := make([]string, len(c.pastaArgs))
	copy(out, c.pastaArgs)
	return out
}

// ResolverAddr returns the resolver's listening address, for use
// as the container's --dns flag.
func (c *NetworkCapsule) ResolverAddr() netip.AddrPort {
	return netip.AddrPortFrom(loopbackV4, resolverPort)
}

// Start binds the resolver and mediator listeners and launches
// their serve goroutines. They run until Stop or until ctx is
// cancelled. Returns an error if binding fails or if the capsule
// is already started or stopped.
func (c *NetworkCapsule) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.state == stateStopped {
		return ErrCapsuleClosed
	}
	if c.state == stateStarted {
		return errors.New("capsule: already started")
	}

	// Port 0 asks the kernel for a free loopback port per listener, so
	// concurrent controllers sharing one loopback never collide. The
	// resolver's UDP and TCP sockets get separate ports; pasta takes
	// separate host ports for its -T and -U forwards.
	lc := net.ListenConfig{}
	loopbackAny := netip.AddrPortFrom(loopbackV4, 0).String()
	udp, err := lc.ListenPacket(ctx, "udp", loopbackAny)
	if err != nil {
		return fmt.Errorf("capsule: bind resolver UDP: %w", err)
	}
	tcp, err := lc.Listen(ctx, "tcp", loopbackAny)
	if err != nil {
		closer.Warn(udp, "capsule resolver UDP")
		return fmt.Errorf("capsule: bind resolver TCP: %w", err)
	}
	mtcp, err := lc.Listen(ctx, "tcp", loopbackAny)
	if err != nil {
		closer.Warn(udp, "capsule resolver UDP")
		closer.Warn(tcp, "capsule resolver TCP")
		return fmt.Errorf("capsule: bind mediator TCP: %w", err)
	}
	// The listeners bind IPv4 loopback, so each address is a *net.UDPAddr
	// or *net.TCPAddr with a uint16 port.
	c.pastaArgs = egress.BuildPastaArgs(resolverPort,
		listenerPort(tcp.Addr()), listenerPort(udp.LocalAddr()),
		mediatorPort, listenerPort(mtcp.Addr()), c.frontPort)

	c.resolverUDP = udp
	c.resolverTCP = tcp
	c.mediatorTCP = mtcp

	serveCtx, cancel := context.WithCancel(ctx)
	c.serveCancel = cancel
	g, gctx := errgroup.WithContext(serveCtx)
	c.serveGroup = g

	g.Go(func() error { return c.resolver.Serve(gctx, c.resolverUDP, c.resolverTCP) })
	g.Go(func() error { return c.mediator.Serve(gctx, c.mediatorTCP) })

	c.state = stateStarted
	return nil
}

// listenerPort returns the port of a bound loopback listener address.
func listenerPort(a net.Addr) uint16 {
	return netip.MustParseAddrPort(a.String()).Port()
}

// Stop cancels the serve goroutines, waits, and closes the
// listeners. Idempotent. Returns the first non-nil error from
// listener close or goroutine exit. Records remains callable
// after Stop.
func (c *NetworkCapsule) Stop() error {
	c.mu.Lock()
	if c.state == stateStopped {
		c.mu.Unlock()
		return nil
	}
	if c.state == stateNew {
		c.state = stateStopped
		c.mu.Unlock()
		return nil
	}
	// Claim the transition, then release: the serve-group wait below is
	// unbounded until its workers observe cancellation, and a lock held
	// across it turns one blocked connection into a blocked lifecycle.
	// The listener and group fields are written only by Start and are
	// fixed once the state is started.
	c.state = stateStopped
	cancel, group := c.serveCancel, c.serveGroup
	c.mu.Unlock()

	cancel()
	serveErr := group.Wait()

	var firstErr error
	if err := c.resolverUDP.Close(); err != nil {
		firstErr = fmt.Errorf("capsule: resolver UDP close: %w", err)
	}
	if err := c.resolverTCP.Close(); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("capsule: resolver TCP close: %w", err)
	}
	if err := c.mediatorTCP.Close(); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("capsule: mediator TCP close: %w", err)
	}
	if serveErr != nil && firstErr == nil {
		firstErr = fmt.Errorf("capsule: serve: %w", serveErr)
	}

	return firstErr
}

// CloseOutbound force-closes every outbound SSH connection this capsule's
// forwarders still hold to their peers. The executor calls it once the step's
// container is fully reaped: by then any in-flight bridge is either done (its
// upstream already closed and untracked) or aborted (the container died
// mid-clone), and an aborted bridge blocked on the upstream session.Wait is
// unblocked here. The capsule closes only the connections it initiated (the
// peer outbounds); the front's inbound is the engine's, torn down by pasta.
// No lifecycle lock: sshForwards is fixed after New, and each forwarder guards
// its own clients. Idempotent.
func (c *NetworkCapsule) CloseOutbound() {
	for _, f := range c.sshForwards {
		f.closeClients()
	}
}

// Records returns a snapshot of DNS query records and connection
// records collected during serve. Callable before Start (empty),
// during, or after Stop (final).
func (c *NetworkCapsule) Records() Records {
	var ssh []SSHConnectionRecord
	for _, f := range c.sshForwards {
		ssh = append(ssh, f.Records()...)
	}
	return Records{
		DNS:         c.resolver.Records(),
		Connections: c.mediator.Records(),
		SSH:         ssh,
	}
}

// parseHostKeys parses known_hosts-style "<keyType> <base64>" lines into
// public keys for host-key pinning.
func parseHostKeys(lines []string) ([]ssh.PublicKey, error) {
	out := make([]ssh.PublicKey, 0, len(lines))
	for _, ln := range lines {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ln))
		if err != nil {
			return nil, fmt.Errorf("parse host key %q: %w", ln, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// pinnedHostKey returns a HostKeyCallback that accepts the connection only if
// the presented host key matches one of pins (by marshaled wire bytes). A
// peer may declare several keys (multiple known_hosts entries); any one
// matches. Mismatch is fail-closed.
func pinnedHostKey(pins []ssh.PublicKey, matched *ssh.PublicKey) ssh.HostKeyCallback {
	want := make(map[string]struct{}, len(pins))
	for _, p := range pins {
		want[string(p.Marshal())] = struct{}{}
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if _, ok := want[string(key.Marshal())]; ok {
			*matched = key
			return nil
		}
		return fmt.Errorf("capsule: ssh host key mismatch")
	}
}

// peerIndexForToken returns the SSH peer index a capability token was issued
// for, or false if the token is not this capsule's. O(n) over a handful of
// peers.
func (c *NetworkCapsule) peerIndexForToken(token string) (int, bool) {
	for k, t := range c.sshTokens {
		if t == token {
			return k, true
		}
	}
	return -1, false
}

// exitStatusFailed is the exit status the container gets when the command on
// the peer reports none: the bridge did not come up, or it ended before the
// command did.
const exitStatusFailed uint32 = 255

// BridgePeer dials the real SSH peer this token was issued for and splices the
// container-facing channel to it, running the command it renders from cmd,
// which the front has parsed, on the upstream. The capsule holds the peer host-
// key pins and drives the host ssh-agent for client auth; the front never
// reaches the peer (ADR-038 D5, left-to-right dialing).
//
// BridgePeer ends the session of the container on every path: the end of the
// output, the exit status, the close of the channel. Only then does it join
// its copy of the container's stdin, which ends when the container answers
// the close or when its connection ends, so a caller that ends a bridge early
// closes that connection before it waits for BridgePeer. ctx bounds the
// upstream from the dial to the running command (ADR-052 D2).
//
// A capsule that has stopped bridges nothing: its step is over, and its tokens
// with it (ADR-038 D5). BridgePeer then returns ErrCapsuleClosed.
func (c *NetworkCapsule) BridgePeer(ctx context.Context, channel ssh.Channel, token string, cmd GitCommand) error {
	status := exitStatusFailed
	var stdinPump sync.WaitGroup
	defer stdinPump.Wait()
	defer func() { finishChannel(channel, status) }()

	k, ok := c.peerIndexForToken(token)
	if !ok {
		return errors.New("capsule: unknown token")
	}
	if c.stopped() {
		return ErrCapsuleClosed
	}
	upstream, err := c.dialPeer(ctx, k, cmd)
	if err != nil {
		return err
	}
	defer closer.Warn(upstream, "capsule upstream conn")
	fwd := c.sshForwards[k]
	fwd.trackClient(upstream)
	defer fwd.untrackClient(upstream)
	stop := context.AfterFunc(ctx, func() {
		closer.Warn(upstream, "capsule upstream conn (cancelled)")
	})
	defer stop()

	status, err = spliceSSH(channel, upstream, cmd.String(), &stdinPump)
	return err
}

// dialPeer connects to the SSH peer with index k and records the attempt,
// allowed or failed. cmd is the command the connection is for.
func (c *NetworkCapsule) dialPeer(ctx context.Context, k int, cmd GitCommand) (*ssh.Client, error) {
	fwd := c.sshForwards[k]
	rec := SSHConnectionRecord{
		Time:     clock.Wall(),
		Host:     fwd.host,
		Port:     fwd.port,
		Decision: mediator.DecisionAllowed,
	}
	upstream, err := c.connectPeer(ctx, k, cmd, &rec)
	if err != nil {
		rec.Decision = mediator.DecisionError
		rec.Err = err.Error()
	}
	fwd.record(rec)
	return upstream, err
}

// connectPeer resolves the SSH peer with index k, dials it, and completes the
// SSH handshake against its pinned host keys with the identities of the host
// ssh-agent, as peerClientConfig admits them. It fills rec with what it
// observes. The agent is needed for the handshake alone and is released on
// return.
//
// No packet is sent for a command that does not survive its own rendering:
// what reaches the peer is what the grammar admits, whoever built cmd.
func (c *NetworkCapsule) connectPeer(ctx context.Context, k int, cmd GitCommand, rec *SSHConnectionRecord) (*ssh.Client, error) {
	if parsed, pErr := ParseGitCommand(cmd.String()); pErr != nil || parsed != cmd {
		return nil, errors.New("capsule: the rendered git command does not parse to the command")
	}
	rec.Command = &cmd

	fwd := c.sshForwards[k]
	addrs, err := fwd.dialer.LookupHost(ctx, fwd.host)
	if err != nil {
		return nil, fmt.Errorf("capsule: resolve %q: %w", fwd.host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("capsule: resolve %q: no addresses", fwd.host)
	}
	rec.Resolved = addrs
	dst := netip.AddrPortFrom(addrs[0], fwd.port)
	rec.Dialed = dst.Addr()

	agentConn, err := transport.DialUnixSocket(ctx, c.agentSock)
	if err != nil {
		return nil, fmt.Errorf("capsule: agent dial: %w", err)
	}
	defer closer.Warn(agentConn, "capsule agent conn")
	var hostKey ssh.PublicKey
	config, err := peerClientConfig(fwd.dialer.Policy(), c.sshPins[k], agent.NewClient(agentConn).Signers, &hostKey)
	if err != nil {
		return nil, err
	}
	conn, err := transport.DialTCP(ctx, dst)
	if err != nil {
		return nil, fmt.Errorf("capsule: upstream dial: %w", err)
	}
	// The handshake waits for the peer and, for a signature, for the agent.
	// Neither wait takes a context, so the end of ctx closes both connections.
	stop := context.AfterFunc(ctx, func() {
		closer.Warn(conn, "capsule upstream conn (cancelled)")
		closer.Warn(agentConn, "capsule agent conn (cancelled)")
	})
	defer stop()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, dst.String(), config)
	if err != nil {
		// NewClientConn has closed conn.
		return nil, fmt.Errorf("capsule: upstream handshake: %w", err)
	}

	algorithms, err := negotiatedAlgorithms(sshConn)
	if err != nil {
		closer.Warn(sshConn, "capsule upstream conn")
		return nil, err
	}
	rec.Algorithms = algorithms
	sum := sha256.Sum256(hostKey.Marshal())
	rec.HostKeyFingerprint = primitive.DigestFromHex(hex.EncodeToString(sum[:]))
	// hostKey matched a pinned key, and every pinned key carries a declared
	// endpoint.HostKeyType, so its type is one of them.
	rec.HostKeyType = endpoint.HostKeyType(hostKey.Type())
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// negotiatedAlgorithms returns the algorithms conn, a client connection,
// negotiated: what the client writes travels to the server. Every connection
// of ssh.NewClientConn reports them, but its type does not say so, so the
// assertion is checked.
func negotiatedAlgorithms(conn ssh.Conn) (*SSHAlgorithms, error) {
	meta, ok := conn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		return nil, errors.New("capsule: upstream connection reports no algorithms")
	}
	a := meta.Algorithms()
	return &SSHAlgorithms{
		KeyExchange:    a.KeyExchange,
		HostKey:        a.HostKey,
		ClientToServer: SSHDirection{Cipher: a.Write.Cipher, MAC: a.Write.MAC},
		ServerToClient: SSHDirection{Cipher: a.Read.Cipher, MAC: a.Read.MAC},
	}, nil
}

// spliceSSH runs cmd on the upstream connection, splices the channel to it,
// and returns the exit status of the command once the command has ended and
// its stdout and stderr are copied. The copy of the container's stdin runs in
// stdinPump, which the caller joins: it ends with the container's side of the
// channel, not with the command. When it ends, the stdin of the command is
// closed, so a command that reads its input to the end sees the end.
func spliceSSH(channel ssh.Channel, upstream *ssh.Client, cmd string, stdinPump *sync.WaitGroup) (uint32, error) {
	session, sErr := upstream.NewSession()
	if sErr != nil {
		return exitStatusFailed, fmt.Errorf("capsule: upstream session: %w", sErr)
	}
	defer closer.Warn(session, "capsule upstream session")

	stdin, inErr := session.StdinPipe()
	if inErr != nil {
		return exitStatusFailed, fmt.Errorf("capsule: stdin pipe: %w", inErr)
	}
	stdout, outErr := session.StdoutPipe()
	if outErr != nil {
		return exitStatusFailed, fmt.Errorf("capsule: stdout pipe: %w", outErr)
	}
	stderr, errErr := session.StderrPipe()
	if errErr != nil {
		return exitStatusFailed, fmt.Errorf("capsule: stderr pipe: %w", errErr)
	}
	if startErr := session.Start(cmd); startErr != nil {
		return exitStatusFailed, fmt.Errorf("capsule: upstream exec: %w", startErr)
	}

	stdinPump.Go(func() {
		copier.Forward(stdin, channel, "capsule stdin")
		// The pipe has no CloseWrite for Forward to call: its Close is the
		// half-close of the upstream channel.
		closer.Warn(stdin, "capsule upstream stdin")
	})
	// stdout and stderr both write to the container channel, so its write
	// side is closed only after both have finished: io.Copy here, not
	// copier.Forward, which half-closes on its own.
	var output sync.WaitGroup
	output.Go(func() {
		if _, cpErr := io.Copy(channel, stdout); cpErr != nil && !closer.IsExpectedClose(cpErr) {
			log.Printf("WARN   capsule stdout: copy: %v", cpErr)
		}
	})
	output.Go(func() {
		if _, cpErr := io.Copy(channel.Stderr(), stderr); cpErr != nil && !closer.IsExpectedClose(cpErr) {
			log.Printf("WARN   capsule stderr: copy: %v", cpErr)
		}
	})

	status := sshExitStatus(session.Wait())
	output.Wait()
	return status, nil
}

// finishChannel ends the session of the container: the end of the output, the
// exit status, the close of the channel, in this order. On a connection that
// is already gone each step is a silent no-op.
func finishChannel(channel ssh.Channel, status uint32) {
	if err := channel.CloseWrite(); err != nil && !closer.IsExpectedClose(err) {
		log.Printf("WARN   capsule channel: half-close: %v", err)
	}
	payload := ssh.Marshal(struct{ Status uint32 }{status})
	if _, err := channel.SendRequest("exit-status", false, payload); err != nil && !closer.IsExpectedClose(err) {
		log.Printf("WARN   capsule channel: exit status: %v", err)
	}
	closer.Warn(channel, "capsule channel")
}

// sshExitStatus extracts the exit status from an ssh.Session.Wait error. A nil
// error is exit 0; an ExitError yields its status clamped to [0,255]; anything
// else is exitStatusFailed.
func sshExitStatus(err error) uint32 {
	if err == nil {
		return 0
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitStatus()
		if code >= 0 && code <= 255 {
			return uint32(code)
		}
	}
	return exitStatusFailed
}
