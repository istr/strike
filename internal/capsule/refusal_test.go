package capsule_test

import (
	"context"
	"errors"
	"testing"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/mediator"
)

// TestRecordRefusal_ReportsWhetherTheRunReadsIt records a refusal before and
// after the capsule has stopped, and one under a token of another capsule.
// Only the first is one the run reads; the last leaves no record.
func TestRecordRefusal_ReportsWhetherTheRunReadsIt(t *testing.T) {
	targets := []capsule.SSHTarget{{Host: "git.example.com", HostKeys: []string{testHostKeyLine(t)}, Port: 2222}}
	c, err := capsule.New("step", nil, targets, 40000, testAgentSock, testCA(t), testDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token := c.Tokens()[0]

	if c.RecordRefusal("not-a-token", capsule.SSHRefusalFurtherChannel) {
		t.Error("a refusal under a foreign token is reported as read")
	}
	if !c.RecordRefusal(token, capsule.SSHRefusalFurtherChannel) {
		t.Error("a refusal before the stop is reported as unread")
	}
	if err := c.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if c.RecordRefusal(token, capsule.SSHRefusalRequestTypeRefused) {
		t.Error("a refusal after the stop is reported as read")
	}

	want := []capsule.SSHRefusal{capsule.SSHRefusalFurtherChannel, capsule.SSHRefusalRequestTypeRefused}
	recs := c.Records().SSH
	if len(recs) != len(want) {
		t.Fatalf("SSH records = %+v, want %d", recs, len(want))
	}
	for i, rec := range recs {
		if rec.Refusal != want[i] || rec.Decision != mediator.DecisionDenied || rec.Host != "git.example.com" || rec.Port != 2222 {
			t.Errorf("record = %+v, want the refusal %q at git.example.com:2222", rec, want[i])
		}
	}
}

// TestBridgePeer_AfterStop asserts that the token of a stopped capsule opens
// nothing: the session of the container ends, and no attempt is recorded.
func TestBridgePeer_AfterStop(t *testing.T) {
	targets := []capsule.SSHTarget{{Host: "git.example.com", HostKeys: []string{testHostKeyLine(t)}}}
	c, err := capsule.New("step", nil, targets, 40000, testAgentSock, testCA(t), testDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	ch := &recordingChannel{}
	cmd := capsule.GitCommand{Name: capsule.GitCommandNameGitUploadPack, Path: "repo"}
	if err := c.BridgePeer(context.Background(), ch, c.Tokens()[0], cmd); !errors.Is(err, capsule.ErrCapsuleClosed) {
		t.Errorf("BridgePeer = %v, want %v", err, capsule.ErrCapsuleClosed)
	}
	if !ch.closed {
		t.Error("the channel is still open")
	}
	if recs := c.Records().SSH; len(recs) != 0 {
		t.Errorf("SSH records = %+v, want none", recs)
	}
}
