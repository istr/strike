package capsule

import (
	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/mediator"
)

// SSHRefusal is the reason a connection of a step container to the front was
// refused. It is the whole of what a record says about what the container
// asked for: no byte the container chose is recorded (ADR-038, amendments of
// 2026-12-20 and 2026-12-21).
type SSHRefusal string

// The reasons a connection is refused for.
const (
	// SSHRefusalExecOutsideGrammar: an exec request ParseGitCommand rejects.
	SSHRefusalExecOutsideGrammar SSHRefusal = "exec-outside-grammar"
	// SSHRefusalRequestTypeRefused: a session request other than env and exec.
	SSHRefusalRequestTypeRefused SSHRefusal = "request-type-refused"
	// SSHRefusalRequestDuringBridge: a session request after the exec request
	// that was admitted.
	SSHRefusalRequestDuringBridge SSHRefusal = "request-during-bridge"
	// SSHRefusalCapsuleStopped: a bridge asked for after the capsule stopped.
	SSHRefusalCapsuleStopped SSHRefusal = "capsule-stopped"
	// SSHRefusalFurtherChannel: a channel besides the one session channel.
	SSHRefusalFurtherChannel SSHRefusal = "further-channel"
	// SSHRefusalGlobalRequestRefused: a request to the connection itself, a
	// remote port forward for one.
	SSHRefusalGlobalRequestRefused SSHRefusal = "global-request-refused"
)

// RecordRefusal records that the front refused a connection that carried
// token, for reason, at the peer the token was issued for. It reports whether
// the record is one the run reads: a run reads the records of a capsule once,
// right after it has stopped, so a refusal at a stopped capsule may go unread,
// and the front leaves a line in the log instead.
func (c *NetworkCapsule) RecordRefusal(token string, reason SSHRefusal) bool {
	k, ok := c.peerIndexForToken(token)
	if !ok {
		return false
	}
	fwd := c.sshForwards[k]
	fwd.record(SSHConnectionRecord{
		Time:     clock.Wall(),
		Host:     fwd.host,
		Port:     fwd.port,
		Decision: mediator.DecisionDenied,
		Refusal:  reason,
	})
	// The state is read after the record is written: a capsule that has not
	// stopped by now is read later, with the record in it.
	return !c.stopped()
}

// stopped reports whether Stop has been called.
func (c *NetworkCapsule) stopped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == stateStopped
}
