package capsule_test

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/mediator"
)

// gitCommandGrammar is the grammar of ADR-038 D1 as its amendments of
// 2026-12-20 and 2026-12-21 state it, written as a regular expression: the
// oracle the parser is compared with. The first class is the second without
// the dash.
var gitCommandGrammar = regexp.MustCompile(
	`\A(git-upload-pack|git-receive-pack) '([\x20\x22-\x26\x28-\x2c\x2e-\x7e][\x20\x22-\x26\x28-\x7e]*)'\z`)

// checkAgainstGrammar compares the parser with the oracle on s and reports
// whether s is a command. For a command, the name and the path are the
// submatches of the oracle, and rendering gives s back.
func checkAgainstGrammar(t *testing.T, s string) bool {
	t.Helper()
	got, err := capsule.ParseGitCommand(s)
	m := gitCommandGrammar.FindStringSubmatch(s)
	if m == nil {
		if err == nil {
			t.Fatalf("ParseGitCommand(%q) = %+v, want an error", s, got)
		}
		return false
	}
	if err != nil {
		t.Fatalf("ParseGitCommand(%q): %v, want a command", s, err)
	}
	want := capsule.GitCommand{Name: capsule.GitCommandName(m[1]), Path: m[2]}
	if got != want {
		t.Fatalf("ParseGitCommand(%q) = %+v, want %+v", s, got, want)
	}
	if r := got.String(); r != s {
		t.Fatalf("ParseGitCommand(%q) renders as %q", s, r)
	}
	return true
}

// TestParseGitCommand_Exhaustive compares the parser with the grammar on every
// sequence of up to six tokens: the two names, a prefix of one, each byte the
// grammar gives a meaning, a letter, and a byte from each refused range. The
// counts pin that the enumeration is complete and reaches commands.
func TestParseGitCommand_Exhaustive(t *testing.T) {
	const maxTokens, wantStrings, wantCommands = 6, 1948717, 70
	tokens := []string{
		"git-upload-pack", "git-receive-pack", "git-upload-pac",
		" ", "'", "!", "-", "a", "\n", "\x7f", "\x80",
	}
	var stringsSeen, commands int
	var walk func(prefix string, left int)
	walk = func(prefix string, left int) {
		stringsSeen++
		if checkAgainstGrammar(t, prefix) {
			commands++
		}
		if left == 0 {
			return
		}
		for _, tok := range tokens {
			walk(prefix+tok, left-1)
		}
	}
	walk("", maxTokens)
	if stringsSeen != wantStrings || commands != wantCommands {
		t.Errorf("checked %d strings with %d commands, want %d with %d", stringsSeen, commands, wantStrings, wantCommands)
	}
}

// TestParseGitCommand_ByteSweep compares the parser with the grammar on every
// command one byte away from a valid one: each byte value inserted at each
// position and in place of each byte, and each byte removed.
func TestParseGitCommand_ByteSweep(t *testing.T) {
	const wantStrings, wantCommands = 69765, 4769
	var stringsSeen, commands int
	check := func(s string) {
		stringsSeen++
		if checkAgainstGrammar(t, s) {
			commands++
		}
	}
	for _, name := range []string{"git-upload-pack", "git-receive-pack"} {
		for _, path := range []string{"a", "a b", "x/y.git"} {
			seed := name + " '" + path + "'"
			for i := range len(seed) + 1 {
				// The byte wraps around after its 256 values.
				var one [1]byte
				for range 256 {
					check(seed[:i] + string(one[:]) + seed[i:])
					if i < len(seed) {
						check(seed[:i] + string(one[:]) + seed[i+1:])
					}
					one[0]++
				}
				if i < len(seed) {
					check(seed[:i] + seed[i+1:])
				}
			}
		}
	}
	if stringsSeen != wantStrings || commands != wantCommands {
		t.Errorf("checked %d strings with %d commands, want %d with %d", stringsSeen, commands, wantStrings, wantCommands)
	}
}

// TestParseGitCommand_ErrorsCarryNoInput asserts that no refusal repeats a
// byte sequence of the request.
func TestParseGitCommand_ErrorsCarryNoInput(t *testing.T) {
	const marker = "MARKER"
	for _, s := range []string{
		marker,
		marker + " 'a'",
		"git-upload-pack " + marker,
		"git-upload-pack '-" + marker + "'",
		"git-upload-pack '" + marker + "!'",
	} {
		_, err := capsule.ParseGitCommand(s)
		if err == nil {
			t.Fatalf("ParseGitCommand(%q): want an error", s)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("ParseGitCommand(%q): error %q repeats the request", s, err)
		}
	}
}

// recordingChannel is the container side of a bridge that never comes up: its
// stdin is at its end, and it keeps what the bridge sends.
type recordingChannel struct {
	request string
	payload []byte
	stderr  bytes.Buffer
	closed  bool
}

func (c *recordingChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *recordingChannel) Write(p []byte) (int, error) { return len(p), nil }
func (c *recordingChannel) CloseWrite() error           { return nil }
func (c *recordingChannel) Stderr() io.ReadWriter       { return &c.stderr }

func (c *recordingChannel) Close() error {
	c.closed = true
	return nil
}

func (c *recordingChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	c.request, c.payload = name, payload
	return true, nil
}

var _ ssh.Channel = (*recordingChannel)(nil)

// TestBridgePeer_RefusesBeforeTheDial asserts that a token of another capsule
// and a command that does not survive its own rendering end the session of the
// container with the status of a failed bridge before anything is dialed. Only
// the second has a peer to be recorded at, and its record leaves the command
// out.
func TestBridgePeer_RefusesBeforeTheDial(t *testing.T) {
	targets := []capsule.SSHTarget{{Host: "git.example.com", HostKeys: []string{testHostKeyLine(t)}}}
	c, err := capsule.New("step", nil, targets, 40000, testAgentSock, testCA(t), testDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	valid := capsule.GitCommand{Name: capsule.GitCommandNameGitUploadPack, Path: "repo"}
	escaping := capsule.GitCommand{Name: capsule.GitCommandNameGitUploadPack, Path: "repo'; id; '"}
	tests := []struct {
		name        string
		token       string
		wantErr     string
		cmd         capsule.GitCommand
		wantRecords int
	}{
		{name: "unknown token", token: "not-a-token", cmd: valid, wantErr: "unknown token"},
		{name: "command outside the grammar", token: c.Tokens()[0], cmd: escaping, wantErr: "does not parse", wantRecords: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch := &recordingChannel{}
			bErr := c.BridgePeer(context.Background(), ch, tt.token, tt.cmd)
			if bErr == nil || !strings.Contains(bErr.Error(), tt.wantErr) {
				t.Fatalf("BridgePeer = %v, want an error containing %q", bErr, tt.wantErr)
			}
			if want := []byte{0, 0, 0, 255}; ch.request != "exit-status" || !bytes.Equal(ch.payload, want) {
				t.Errorf("sent %q %v, want exit-status %v", ch.request, ch.payload, want)
			}
			if !ch.closed {
				t.Error("the channel is still open")
			}
			recs := c.Records().SSH
			if len(recs) != tt.wantRecords {
				t.Fatalf("SSH records = %d, want %d", len(recs), tt.wantRecords)
			}
			for _, rec := range recs {
				if rec.Decision != mediator.DecisionError || rec.Command != nil || rec.Dialed.IsValid() {
					t.Errorf("record = %+v, want an error with no command and no dial", rec)
				}
			}
		})
	}
}
