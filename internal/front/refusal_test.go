package front_test

import (
	"context"
	"io"
	"log"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/mediator"
)

// checkRefusals asserts that recs are the refusals named by reasons, in this
// order, and that each record holds the time, the declared host and port, the
// decision and the reason, and nothing else.
func checkRefusals(t *testing.T, recs []capsule.SSHConnectionRecord, reasons ...capsule.SSHRefusal) {
	t.Helper()
	if len(recs) != len(reasons) {
		t.Fatalf("records = %+v, want %d refusals %q", recs, len(reasons), reasons)
	}
	for i, reason := range reasons {
		rec := recs[i]
		want := capsule.SSHConnectionRecord{
			Time:     rec.Time,
			Host:     "upstream.test",
			Port:     rec.Port,
			Decision: mediator.DecisionDenied,
			Refusal:  reason,
		}
		if !reflect.DeepEqual(rec, want) {
			t.Errorf("record = %+v, want %+v", rec, want)
		}
		if rec.Time.IsZero() || rec.Port == 0 {
			t.Errorf("record = %+v, want a time and a port", rec)
		}
	}
}

// waitClosed waits until the front has closed conn. The error says only how
// the connection ended, which depends on what was under way.
func waitClosed(t *testing.T, conn ssh.Conn) {
	t.Helper()
	if err := conn.Wait(); err != nil {
		t.Logf("connection ended: %v", err)
	}
}

// logLines is a log output that hands every line to a test.
type logLines chan string

// Write never blocks: a line that finds the channel full is dropped.
func (l logLines) Write(p []byte) (int, error) {
	select {
	case l <- string(p):
	default:
	}
	return len(p), nil
}

// captureLog redirects the default logger for the duration of the test.
func captureLog(t *testing.T) logLines {
	t.Helper()
	lines := make(logLines, 256)
	prev := log.Writer()
	log.SetOutput(lines)
	t.Cleanup(func() { log.SetOutput(prev) })
	return lines
}

// wait returns when a line that contains want has been logged.
func (l logLines) wait(want string) {
	for line := range l {
		if strings.Contains(line, want) {
			return
		}
	}
}

// sendRequest sends a request on session and reports whether it was granted.
func sendRequest(session *ssh.Session, name string, payload []byte) bool {
	ok, err := session.SendRequest(name, true, payload)
	return ok && err == nil
}

// sendGlobal sends a request on conn and reports whether it was granted.
func sendGlobal(conn ssh.Conn, name string) bool {
	ok, _, err := conn.SendRequest(name, true, nil)
	return ok && err == nil
}

// TestRefusal_BeforeTheCommand asks, with a valid token, for each kind of
// thing the front refuses before a command runs. Each time the front closes
// the connection and leaves one record with the reason; the peer is not
// reached.
func TestRefusal_BeforeTheCommand(t *testing.T) {
	tests := []struct {
		ask    func(conn *ssh.Client, session *ssh.Session) bool
		name   string
		reason capsule.SSHRefusal
	}{
		{
			name:   "command outside the grammar",
			reason: capsule.SSHRefusalExecOutsideGrammar,
			ask:    func(_ *ssh.Client, s *ssh.Session) bool { return s.Start("id") == nil },
		},
		{
			name:   "malformed exec payload",
			reason: capsule.SSHRefusalExecOutsideGrammar,
			ask:    func(_ *ssh.Client, s *ssh.Session) bool { return sendRequest(s, "exec", []byte{0}) },
		},
		{
			name:   "shell",
			reason: capsule.SSHRefusalRequestTypeRefused,
			ask:    func(_ *ssh.Client, s *ssh.Session) bool { return s.Shell() == nil },
		},
		{
			name:   "subsystem",
			reason: capsule.SSHRefusalRequestTypeRefused,
			ask:    func(_ *ssh.Client, s *ssh.Session) bool { return s.RequestSubsystem("sftp") == nil },
		},
		{
			name:   "remote forward",
			reason: capsule.SSHRefusalGlobalRequestRefused,
			ask:    func(c *ssh.Client, _ *ssh.Session) bool { return sendGlobal(c, "tcpip-forward") },
		},
		{
			name:   "second session",
			reason: capsule.SSHRefusalFurtherChannel,
			ask: func(c *ssh.Client, _ *ssh.Session) bool {
				_, err := c.NewSession()
				return err == nil
			},
		},
		{
			name:   "local forward",
			reason: capsule.SSHRefusalFurtherChannel,
			ask: func(c *ssh.Client, _ *ssh.Session) bool {
				_, _, err := c.OpenChannel("direct-tcpip", nil)
				return err == nil
			},
		},
	}
	peer := startUpstreamPeer(t, func(ssh.Channel, string) {})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bridge := startTestBridge(context.Background(), t, peer)
			conn := bridge.dial(t)
			if tt.ask(conn, bridge.openSession(t, conn)) {
				t.Error("the front granted the request")
			}
			waitClosed(t, conn)
			checkRefusals(t, bridge.capsule.Records().SSH, tt.reason)
		})
	}
}

// TestRefusal_GlobalRequestBeforeTheToken asks for a remote forward before the
// session that carries the token, as OpenSSH does. The front acts on it when
// the token arrives, before any command can run.
func TestRefusal_GlobalRequestBeforeTheToken(t *testing.T) {
	peer := startUpstreamPeer(t, func(ssh.Channel, string) {})
	bridge := startTestBridge(context.Background(), t, peer)
	conn := bridge.dial(t)

	if sendGlobal(conn, "tcpip-forward") {
		t.Error("the front granted the remote forward")
	}
	session, err := conn.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	if err := session.Setenv("STRIKE_PEER", bridge.token); err == nil {
		t.Error("the front accepted the token after it refused a global request")
	}
	waitClosed(t, conn)
	checkRefusals(t, bridge.capsule.Records().SSH, capsule.SSHRefusalGlobalRequestRefused)
}

// TestRefusal_KeepaliveIsNone sends a keepalive before and after the token.
// The front answers each with a failure, the command runs, and nothing but its
// connection is recorded.
func TestRefusal_KeepaliveIsNone(t *testing.T) {
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		echoAndExit(channel, "", "", 0)
	})
	bridge := startTestBridge(context.Background(), t, peer)
	conn := bridge.dial(t)

	keepalive := func(when string) {
		t.Helper()
		if ok, _, err := conn.SendRequest("keepalive@openssh.com", true, nil); ok || err != nil {
			t.Errorf("keepalive %s = %v, %v, want a failure on an open connection", when, ok, err)
		}
	}
	keepalive("before the token")
	session, _, _ := bridge.startCommandOn(t, conn, "git-upload-pack 'repo'")
	if got := waitExitStatus(t, session); got != 0 {
		t.Errorf("exit status = %d, want 0", got)
	}
	keepalive("after the command")
	recs := bridge.capsule.Records().SSH
	if len(recs) != 1 || recs[0].Decision != mediator.DecisionAllowed {
		t.Errorf("records = %+v, want one allowed connection", recs)
	}
}

// TestRefusal_RequestDuringBridge sends more requests than the transport
// buffers while the command runs. The first ends the connection of the
// container and the command on the peer; the connection keeps its record, and
// one refusal follows it.
func TestRefusal_RequestDuringBridge(t *testing.T) {
	running, ended := make(chan struct{}, 1), make(chan struct{}, 1)
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		running <- struct{}{}
		// Returns when the bridge has closed the connection.
		if _, err := io.Copy(io.Discard, channel); err != nil {
			log.Printf("test upstream read stdin: %v", err)
		}
		ended <- struct{}{}
	})
	bridge := startTestBridge(context.Background(), t, peer)
	conn := bridge.dial(t)
	session, _, _ := bridge.startCommandOn(t, conn, "git-upload-pack 'repo'")
	<-running

	for range 40 {
		if _, err := session.SendRequest("window-change", false, nil); err != nil {
			// The front has closed the connection.
			break
		}
	}
	waitClosed(t, conn)
	<-ended
	recs := bridge.capsule.Records().SSH
	if len(recs) != 2 || recs[0].Decision != mediator.DecisionAllowed {
		t.Fatalf("records = %+v, want one allowed connection and one refusal", recs)
	}
	checkRefusals(t, recs[1:], capsule.SSHRefusalRequestDuringBridge)
}

// TestRefusal_ChannelAfterTheSession opens a second session after the first
// has ended normally: one connection carries one session.
func TestRefusal_ChannelAfterTheSession(t *testing.T) {
	peer := startUpstreamPeer(t, func(channel ssh.Channel, _ string) {
		echoAndExit(channel, "", "", 0)
	})
	bridge := startTestBridge(context.Background(), t, peer)
	conn := bridge.dial(t)
	session, _, _ := bridge.startCommandOn(t, conn, "git-upload-pack 'repo'")
	if got := waitExitStatus(t, session); got != 0 {
		t.Errorf("exit status = %d, want 0", got)
	}

	if _, err := conn.NewSession(); err == nil {
		t.Error("the front opened a second session")
	}
	waitClosed(t, conn)
	recs := bridge.capsule.Records().SSH
	if len(recs) != 2 || recs[0].Decision != mediator.DecisionAllowed {
		t.Fatalf("records = %+v, want one allowed connection and one refusal", recs)
	}
	checkRefusals(t, recs[1:], capsule.SSHRefusalFurtherChannel)
}

// TestConnection_EndCancelsTheDial closes the connection of the container
// while the bridge waits for the handshake of a peer that never answers: the
// bridge gives the connection to the peer up.
func TestConnection_EndCancelsTheDial(t *testing.T) {
	reached := make(chan struct{}, 1)
	hostKey, clientPriv := testClientKey(t)
	l := startStalledListener(t, "tcp", "127.0.0.1:0", reached)
	bridge := startTestBridge(context.Background(), t, testPeer{
		hostKeyLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey))),
		agentSock:   startTestAgent(t, clientPriv),
		port:        netip.MustParseAddrPort(l.Addr().String()).Port(),
	})
	conn := bridge.dial(t)
	bridge.startCommandOn(t, conn, "git-upload-pack 'repo'")
	<-reached

	closeExpected(t, conn, "ssh conn")
	<-reached
}

// TestRefusal_WithoutValidToken asserts that a refusal that belongs to no step
// leaves a line in the log and no record.
func TestRefusal_WithoutValidToken(t *testing.T) {
	const command = "git-upload-pack 'repo'"
	tests := []struct {
		ask   func(conn *ssh.Client, session *ssh.Session) bool
		name  string
		token string
		want  string
	}{
		{
			name: "command, no token",
			want: "front: refused: exec request without a valid token",
			ask:  func(_ *ssh.Client, s *ssh.Session) bool { return s.Start(command) == nil },
		},
		{
			name:  "command, unknown token",
			token: "not-a-token",
			want:  "front: refused: exec request without a valid token",
			ask:   func(_ *ssh.Client, s *ssh.Session) bool { return s.Start(command) == nil },
		},
		{
			name: "shell, no token",
			want: "front: refused without a valid token: request-type-refused",
			ask:  func(_ *ssh.Client, s *ssh.Session) bool { return s.Shell() == nil },
		},
		{
			name:  "remote forward, unknown token",
			token: "not-a-token",
			want:  "front: refused without a valid token: global-request-refused",
			ask: func(c *ssh.Client, _ *ssh.Session) bool {
				granted := sendGlobal(c, "tcpip-forward")
				// The front keeps the refusal until the connection ends.
				return c.Close() != nil || granted
			},
		},
	}
	peer := startUpstreamPeer(t, func(ssh.Channel, string) {})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := captureLog(t)
			bridge := startTestBridge(context.Background(), t, peer)
			conn := bridge.dial(t)
			session, err := conn.NewSession()
			if err != nil {
				t.Fatalf("new session: %v", err)
			}
			if tt.token != "" {
				if err := session.Setenv("STRIKE_PEER", tt.token); err != nil {
					t.Fatalf("setenv: %v", err)
				}
			}
			if tt.ask(conn, session) {
				t.Error("the front granted the request")
			}
			waitClosed(t, conn)
			lines.wait(tt.want)
			checkRefusals(t, bridge.capsule.Records().SSH)
		})
	}
}

// TestRefusal_CapsuleStopped uses a token whose step is over. No command
// reaches the peer, and every refusal leaves a line in the log besides its
// record, which no run may read any more.
func TestRefusal_CapsuleStopped(t *testing.T) {
	tests := []struct {
		name   string
		cmd    string
		reason capsule.SSHRefusal
	}{
		{name: "git command", cmd: "git-upload-pack 'repo'", reason: capsule.SSHRefusalCapsuleStopped},
		{name: "command outside the grammar", cmd: "id", reason: capsule.SSHRefusalExecOutsideGrammar},
	}
	peer := startUpstreamPeer(t, func(ssh.Channel, string) {})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := captureLog(t)
			bridge := startTestBridge(context.Background(), t, peer)
			if err := bridge.capsule.Stop(); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			conn := bridge.dial(t)
			// The git command is admitted before the capsule is asked.
			if err := bridge.openSession(t, conn).Start(tt.cmd); err != nil {
				t.Logf("start: %v", err)
			}
			waitClosed(t, conn)
			lines.wait("front: refused after the capsule has stopped: " + string(tt.reason))
			checkRefusals(t, bridge.capsule.Records().SSH, tt.reason)
		})
	}
}
