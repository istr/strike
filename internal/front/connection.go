package front

import (
	"context"
	"errors"
	"log"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/closer"
)

const (
	// peerVariable is the environment variable that carries the capability
	// token of a session (ADR-038 D5).
	peerVariable = "STRIKE_PEER"

	// keepaliveRequest is the one global request that is not a refusal: a
	// client sends it to see that the front is alive, and any answer tells it.
	keepaliveRequest = "keepalive@openssh.com"
)

// connection is one SSH connection of a step container. It carries one
// session, the session runs one git command, and the first thing the
// container asks for beyond that is refused and closes the connection
// (ADR-038, amendments of 2026-12-20 and 2026-12-21).
//
// The goroutine that calls run owns every field; the bridge runs in a second
// one, which run joins (ADR-052 D2).
type connection struct {
	conn     ssh.Conn
	front    *Front
	caps     *capsule.NetworkCapsule // the capsule token belongs to; nil without a valid token
	cancel   context.CancelFunc      // ends the bridge
	session  ssh.Channel             // the one session channel; nil until it is open
	requests <-chan *ssh.Request     // the requests of session
	bridge   <-chan error            // delivers what BridgePeer returns; nil while no bridge runs
	token    string
	admitted bool // an exec request was admitted; no request may follow it
	pending  bool // a global request was refused before a valid token was known
	refused  bool // the connection is refused and closed; what is left is only read
}

// run serves the connection until its transport has ended and its bridge has
// returned. It reads every source for the whole life of the connection: the
// transport delivers requests and channels in order and stops at the first one
// nobody reads, so a source left unread would keep it from ending. ctx is the
// context c.cancel cancels; the bridge runs under it.
func (c *connection) run(ctx context.Context, channels <-chan ssh.NewChannel, globals <-chan *ssh.Request) {
	for channels != nil || globals != nil || c.requests != nil || c.bridge != nil {
		select {
		case ch, ok := <-channels:
			if !ok {
				// The transport has ended, and nobody is left to bridge for.
				channels = nil
				c.cancel()
				continue
			}
			c.handleChannel(ch)
		case req, ok := <-globals:
			if !ok {
				globals = nil
				continue
			}
			c.handleGlobal(req)
		case req, ok := <-c.requests:
			if !ok {
				c.requests = nil
				continue
			}
			c.handleRequest(ctx, req)
		case err := <-c.bridge:
			c.bridge = nil
			c.handleBridgeEnd(err)
		}
	}
}

// handleChannel opens the one session channel. Every other channel is refused,
// whatever its type and whenever it comes.
func (c *connection) handleChannel(ch ssh.NewChannel) {
	if c.refused {
		return
	}
	if c.session != nil || ch.ChannelType() != "session" {
		c.refuse(capsule.SSHRefusalFurtherChannel, func() {
			if err := ch.Reject(ssh.Prohibited, "one session channel"); err != nil && !closer.IsExpectedClose(err) {
				log.Printf("WARN   front: reject channel: %v", err)
			}
		})
		return
	}
	session, requests, err := ch.Accept()
	if err != nil {
		// The transport has ended; its sources close next.
		return
	}
	c.session, c.requests = session, requests
}

// handleGlobal answers a request to the connection itself. The front grants
// none. All but the keepalive are refusals; one that comes before a valid
// token is kept, because OpenSSH asks for its remote forwards before it opens
// the session that carries the token.
func (c *connection) handleGlobal(req *ssh.Request) {
	switch {
	case c.refused:
	case req.Type == keepaliveRequest:
		replyReq(req, false)
	case c.caps == nil:
		c.pending = true
		replyReq(req, false)
	default:
		c.refuse(capsule.SSHRefusalGlobalRequestRefused, func() { replyReq(req, false) })
	}
}

// handleRequest dispatches a request of the session.
func (c *connection) handleRequest(ctx context.Context, req *ssh.Request) {
	switch {
	case c.refused:
	case c.admitted:
		c.refuse(capsule.SSHRefusalRequestDuringBridge, func() { replyReq(req, false) })
	case req.Type == "env":
		c.handleEnv(req)
	case req.Type == "exec":
		c.handleExec(ctx, req)
	default:
		c.refuse(capsule.SSHRefusalRequestTypeRefused, func() { replyReq(req, false) })
	}
}

// handleEnv accepts every variable and reads the token alone; nothing is
// passed on. A global request refused before the token was known is acted on
// here, before any command can run.
func (c *connection) handleEnv(req *ssh.Request) {
	var env struct{ Name, Value string }
	if ssh.Unmarshal(req.Payload, &env) == nil && env.Name == peerVariable {
		c.token = env.Value
		c.caps, _ = c.front.Lookup(env.Value)
	}
	if c.pending && c.caps != nil {
		c.refuse(capsule.SSHRefusalGlobalRequestRefused, func() { replyReq(req, false) })
		return
	}
	replyReq(req, true)
}

// handleExec admits an exec request that comes with a valid token and holds
// one of the two git commands (ADR-038 D1), and starts the bridge. The token
// is checked first, so a refused command has a step it is recorded in. The
// bytes of the request go no further than the parser.
func (c *connection) handleExec(ctx context.Context, req *ssh.Request) {
	if c.caps == nil {
		log.Printf("WARN   front: refused: exec request without a valid token")
		c.end(func() { replyReq(req, false) })
		return
	}
	cmd, err := parseExec(req.Payload)
	if err != nil {
		c.refuse(capsule.SSHRefusalExecOutsideGrammar, func() { replyReq(req, false) })
		return
	}
	replyReq(req, true)
	c.admitted = true
	caps, session, token := c.caps, c.session, c.token
	done := make(chan error, 1)
	c.bridge = done
	go func() { done <- caps.BridgePeer(ctx, session, token, cmd) }()
}

// parseExec parses the payload of an exec request.
func parseExec(payload []byte) (capsule.GitCommand, error) {
	var ex struct{ Command string }
	if err := ssh.Unmarshal(payload, &ex); err != nil {
		return capsule.GitCommand{}, err
	}
	return capsule.ParseGitCommand(ex.Command)
}

// handleBridgeEnd handles the return of the bridge, which has ended the
// session of the container. After a session that ended normally the front
// waits for the client to disconnect. After a refusal the error is the end the
// front itself brought about.
func (c *connection) handleBridgeEnd(err error) {
	switch {
	case err == nil || c.refused:
	case errors.Is(err, capsule.ErrCapsuleClosed):
		c.refuse(capsule.SSHRefusalCapsuleStopped, func() {})
	default:
		log.Printf("WARN   front: bridge peer: %v", err)
	}
}

// refuse ends the connection for reason; answer tells the client. The refusal
// is recorded in the capsule of the token; without a valid token, or when the
// capsule has stopped and no run may read the record, it leaves a line in the
// log.
func (c *connection) refuse(reason capsule.SSHRefusal, answer func()) {
	if c.caps == nil {
		log.Printf("WARN   front: refused without a valid token: %s", reason)
	} else if !c.caps.RecordRefusal(c.token, reason) {
		log.Printf("WARN   front: refused after the capsule has stopped: %s", reason)
	}
	c.end(answer)
}

// end cancels the bridge and closes the connection, after answer has told the
// client. While a bridge runs there is no answer: it would queue behind the
// output of the bridge, and a client that does not read would hold the
// connection open. end does not wait for the bridge: a copy to or from the
// container ends only with the connection, so run joins the bridge once the
// transport has ended.
func (c *connection) end(answer func()) {
	c.refused = true
	c.cancel()
	if c.bridge == nil {
		answer()
	}
	closer.Warn(c.conn, "front ssh conn (refused)")
}
