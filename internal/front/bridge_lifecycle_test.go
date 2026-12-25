package front_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/front"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/testutil"
)

// testPeer is what a capsule needs to reach an SSH peer: its port on the
// loopback, its pinned host keys, the agent socket, and what the lane declares
// to admit, nil for everything.
type testPeer struct {
	algorithm    *endpoint.Algorithm
	agentSock    string
	hostKeyLines []string
	port         uint16
}

// testBridge is a started front with one capsule that declares one SSH peer.
type testBridge struct {
	front   *front.Front
	capsule *capsule.NetworkCapsule
	token   string
}

// startTestBridge builds a capsule for peer, registers it at a new front, and
// starts the front with ctx, the context every bridge runs under.
func startTestBridge(ctx context.Context, t *testing.T, peer testPeer) testBridge {
	t.Helper()
	policy := peer.algorithm.Policy()
	f, err := front.New(context.Background(), testHostKeys(t), policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testutil.CloseLog(t, f, "front") })
	targets := []capsule.SSHTarget{{
		Host:     "upstream.test",
		HostKeys: peer.hostKeyLines,
		Port:     peer.port,
	}}
	caps, err := capsule.New("bridge-step", nil, targets, 40000, peer.agentSock, bridgeTestCA(t),
		testutil.StartDoTResolverUnder(t, netip.MustParseAddr("127.0.0.1"), policy))
	if err != nil {
		t.Fatalf("capsule.New: %v", err)
	}
	token := caps.Tokens()[0]
	if err := f.Register(token, caps); err != nil {
		t.Fatal(err)
	}
	f.Start(ctx)
	return testBridge{front: f, capsule: caps, token: token}
}

// dial opens a connection to the front.
func (b testBridge) dial(t *testing.T) *ssh.Client {
	t.Helper()
	conn, err := ssh.Dial("tcp", b.front.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.FixedHostKey(b.front.HostKeyPublic()[0]),
	})
	if err != nil {
		t.Fatalf("dial front SSH: %v", err)
	}
	t.Cleanup(func() { closeExpected(t, conn, "ssh conn") })
	return conn
}

// openSession opens a session on conn and presents the token.
func (b testBridge) openSession(t *testing.T, conn *ssh.Client) *ssh.Session {
	t.Helper()
	session, err := conn.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	if err := session.Setenv("STRIKE_PEER", b.token); err != nil {
		t.Fatalf("setenv: %v", err)
	}
	return session
}

// startCommand runs cmd in a session on a new connection and returns the
// session with its stdin, which stays open until the test closes it, and its
// stdout.
func (b testBridge) startCommand(t *testing.T, cmd string) (*ssh.Session, io.WriteCloser, io.Reader) {
	t.Helper()
	return b.startCommandOn(t, b.dial(t), cmd)
}

// startCommandOn does on conn what startCommand does on a new connection.
func (b testBridge) startCommandOn(t *testing.T, conn *ssh.Client, cmd string) (*ssh.Session, io.WriteCloser, io.Reader) {
	t.Helper()
	session := b.openSession(t, conn)
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start(cmd); err != nil {
		t.Fatalf("start: %v", err)
	}
	return session, stdin, stdout
}

// closeExpected closes c and logs an error the way testutil.CloseLog does,
// apart from the error of a connection that is already closed.
func closeExpected(t *testing.T, c io.Closer, what string) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("%s: close: %v", what, err)
	}
}

// waitExitStatus waits for the session to end and returns the exit status the
// front relayed. A session that ends without one fails the test.
func waitExitStatus(t *testing.T, session *ssh.Session) int {
	t.Helper()
	err := session.Wait()
	if err == nil {
		return 0
	}
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("session wait: %v", err)
	}
	return exitErr.ExitStatus()
}

// testClientKey generates the key the agent holds for the upstream.
func testClientKey(t *testing.T) (ssh.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshPub, priv
}

// startUpstreamPeer starts an upstream that runs run for every command, with
// an agent that holds the key it accepts.
func startUpstreamPeer(t *testing.T, run func(channel ssh.Channel, cmd string)) testPeer {
	t.Helper()
	clientPub, clientPriv := testClientKey(t)
	upstream := startTestUpstreamSSH(t, clientPub, run)
	t.Cleanup(func() { testutil.CloseLog(t, upstream.listener, "upstream listener") })
	return testPeer{
		hostKeyLines: []string{upstream.hostKeyLine()},
		agentSock:    startTestAgent(t, clientPriv),
		port:         upstream.port(),
	}
}

// startStalledListener listens on network and address, reports on reached the
// first byte a client sends, never answers it, and reports on reached once more
// when the client has closed the connection.
func startStalledListener(t *testing.T, network, address string, reached chan<- struct{}) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testutil.CloseLog(t, l, "stalled listener") })
	go func() {
		conn, aErr := l.Accept()
		if aErr != nil {
			return
		}
		if _, rErr := io.ReadFull(conn, make([]byte, 1)); rErr == nil {
			reached <- struct{}{}
		}
		if _, cErr := io.Copy(io.Discard, conn); cErr != nil {
			log.Printf("stalled listener: read: %v", cErr)
		}
		if cErr := conn.Close(); cErr != nil {
			log.Printf("stalled listener: close: %v", cErr)
		}
		reached <- struct{}{}
	}()
	return l
}

// TestBridge_UpstreamEndsFirst runs a command that fails without reading its
// input, as git does for a repository that does not exist, while the container
// still holds its stdin open: the container gets the end of the output and the
// exit status.
func TestBridge_UpstreamEndsFirst(t *testing.T) {
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		echoAndExit(channel, "partial output\n", "repository not found\n", 128)
	})
	bridge := startTestBridge(context.Background(), t, peer)

	session, stdin, stdout := bridge.startCommand(t, "git-upload-pack 'missing'")
	out, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if got, want := string(out), "partial output\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := waitExitStatus(t, session); got != 128 {
		t.Errorf("exit status = %d, want 128", got)
	}
	// Closing it only here keeps it open for the whole session.
	if err := stdin.Close(); err != nil && !errors.Is(err, io.EOF) {
		t.Errorf("close stdin: %v", err)
	}
}

// TestBridge_StdinEndReachesUpstream runs a command that reads its input to
// the end before it answers: the end of the container's stdin reaches it.
func TestBridge_StdinEndReachesUpstream(t *testing.T) {
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		in, err := io.ReadAll(channel)
		if err != nil {
			log.Printf("test upstream read stdin: %v", err)
		}
		echoAndExit(channel, "got "+string(in), "", 0)
	})
	bridge := startTestBridge(context.Background(), t, peer)

	session, stdin, stdout := bridge.startCommand(t, "git-receive-pack 'repo'")
	if _, err := io.WriteString(stdin, "the pack"); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	out, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if got, want := string(out), "got the pack"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := waitExitStatus(t, session); got != 0 {
		t.Errorf("exit status = %d, want 0", got)
	}
}

// TestBridge_ContextEndsBridge cancels the context of a bridge at each point
// where it waits for the other side: the SSH handshake of the peer, the
// answer of the agent, and the running command. Each time the bridge ends
// the session of the container with the status of a failed bridge, and leaves
// one record.
func TestBridge_ContextEndsBridge(t *testing.T) {
	tests := []struct {
		start func(t *testing.T, reached chan<- struct{}) testPeer
		name  string
		want  mediator.Decision
	}{
		{
			name: "handshake",
			want: mediator.DecisionError,
			start: func(t *testing.T, reached chan<- struct{}) testPeer {
				t.Helper()
				hostKey, clientPriv := testClientKey(t)
				l := startStalledListener(t, "tcp", "127.0.0.1:0", reached)
				return testPeer{
					hostKeyLines: []string{keyLine(hostKey)},
					agentSock:    startTestAgent(t, clientPriv),
					port:         netip.MustParseAddrPort(l.Addr().String()).Port(),
				}
			},
		},
		{
			name: "agent",
			want: mediator.DecisionError,
			start: func(t *testing.T, reached chan<- struct{}) testPeer {
				t.Helper()
				peer := startUpstreamPeer(t, func(ssh.Channel, string) {})
				peer.agentSock = t.TempDir() + "/stalled.sock"
				startStalledListener(t, "unix", peer.agentSock, reached)
				return peer
			},
		},
		{
			name: "command",
			want: mediator.DecisionAllowed,
			start: func(t *testing.T, reached chan<- struct{}) testPeer {
				t.Helper()
				return startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
					reached <- struct{}{}
					// Returns when the bridge has closed the connection.
					if _, err := io.Copy(io.Discard, channel); err != nil {
						log.Printf("test upstream read stdin: %v", err)
					}
				})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reached := make(chan struct{}, 1)
			bridge := startTestBridge(ctx, t, tt.start(t, reached))

			session, _, _ := bridge.startCommand(t, "git-upload-pack 'repo'")
			<-reached
			cancel()
			if got := waitExitStatus(t, session); got != 255 {
				t.Errorf("exit status = %d, want 255", got)
			}
			recs := bridge.capsule.Records().SSH
			if len(recs) != 1 {
				t.Fatalf("SSH records = %d, want 1: %+v", len(recs), recs)
			}
			if recs[0].Decision != tt.want {
				t.Errorf("Decision = %q, want %q (%s)", recs[0].Decision, tt.want, recs[0].Err)
			}
		})
	}
}

// TestBridge_RecordsCommandAndAlgorithms asserts that the peer receives the
// rendered command and that the record carries it with the algorithms the
// connection negotiated. The first cipher strike offers is an AEAD cipher,
// which negotiates no MAC, so none is in the serialized record.
func TestBridge_RecordsCommandAndAlgorithms(t *testing.T) {
	const command = "git-receive-pack 'group/a repo.git'"
	peer := startUpstreamPeer(t, func(channel ssh.Channel, cmd string) {
		echoAndExit(channel, cmd, "", 0)
	})
	bridge := startTestBridge(context.Background(), t, peer)

	session, _, stdout := bridge.startCommand(t, command)
	out, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if got := string(out); got != command {
		t.Errorf("the peer received %q, want %q", got, command)
	}
	if got := waitExitStatus(t, session); got != 0 {
		t.Errorf("exit status = %d, want 0", got)
	}

	recs := bridge.capsule.Records().SSH
	if len(recs) != 1 {
		t.Fatalf("SSH records = %d, want 1", len(recs))
	}
	rec := recs[0]
	want := capsule.GitCommand{Name: capsule.GitCommandNameGitReceivePack, Path: "group/a repo.git"}
	if rec.Command == nil || *rec.Command != want {
		t.Errorf("Command = %+v, want %+v", rec.Command, want)
	}
	a := rec.Algorithms
	if a == nil {
		t.Fatal("Algorithms is nil")
	}
	if a.KeyExchange == "" || a.ClientToServer.Cipher == "" || a.ServerToClient.Cipher == "" {
		t.Errorf("Algorithms = %+v, want a key exchange and a cipher in each direction", *a)
	}
	if a.HostKey != ssh.KeyAlgoED25519 {
		t.Errorf("HostKey = %q, want %q", a.HostKey, ssh.KeyAlgoED25519)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"MAC"`) {
		t.Errorf("the record names a MAC for an AEAD cipher: %s", raw)
	}
}

// TestBridge_OutsideGrammarRefused asserts that a request with a valid token
// that is not exactly one git command with one quoted path is refused, opens
// no connection to the peer, and leaves one record that names the reason and
// nothing of the request.
func TestBridge_OutsideGrammarRefused(t *testing.T) {
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		echoAndExit(channel, "", "", 0)
	})
	bridge := startTestBridge(context.Background(), t, peer)

	for _, cmd := range []string{
		"git-upload-pack 'repo'; touch /tmp/pwned",
		"git-upload-pack $(id)",
		"git-upload-pack 'a'\nrm -rf ~",
		"git-upload-pack --strict 'x'",
		"git-upload-pack 'x' 'y'",
		"git-upload-pack '-x'",
		"git-upload-pack ''",
		"git-upload-pack ",
		"git-upload-pack\t'x'",
		"git-upload-pack 'it'\\''s'",
		"git-upload-archive 'x'",
		"sh -c 'git-upload-pack x'",
	} {
		t.Run(cmd, func(t *testing.T) {
			before := len(bridge.capsule.Records().SSH)
			session := bridge.openSession(t, bridge.dial(t))
			if err := session.Start(cmd); err == nil {
				t.Errorf("the front admitted %q", cmd)
			}
			recs := bridge.capsule.Records().SSH[before:]
			checkRefusals(t, recs, capsule.SSHRefusalExecOutsideGrammar)
		})
	}
}
