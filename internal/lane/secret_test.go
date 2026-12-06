package lane_test

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/primitive"
)

func randomHex(t *testing.T) string {
	t.Helper()
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf[:])
}

// lookup returns a lookup into env, the way Config.Lookup serves the
// environment strike read when it started.
func lookup(env map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, set := env[name]
		return value, set
	}
}

// TestReadSecret pins the two source forms and what each rejects: an env://
// variable that is unset or set but empty, and a file:// file that is absent
// or empty without its trailing newlines, are errors that name the source; a
// source of neither form is an error that does not echo it.
func TestReadSecret(t *testing.T) {
	val := randomHex(t)
	dir := t.TempDir()
	for name, content := range map[string]string{"secret.txt": val, "newlines.txt": val + "\n\n", "empty.txt": "", "blank.txt": "\n\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := openTestRoot(t, dir)
	env := lookup(map[string]string{"STRIKE_TEST_SECRET": val, "STRIKE_TEST_EMPTY": ""})
	tests := []struct {
		name    string
		source  lane.SecretSource
		want    string
		wantErr string
	}{
		{name: "env set", source: "env://STRIKE_TEST_SECRET", want: val},
		{name: "env unset", source: "env://STRIKE_TEST_UNSET", wantErr: `env variable "STRIKE_TEST_UNSET" not set`},
		{name: "env set but empty", source: "env://STRIKE_TEST_EMPTY", wantErr: `env variable "STRIKE_TEST_EMPTY" is set but empty`},
		{name: "file", source: "file://secret.txt", want: val},
		{name: "file with trailing newlines", source: "file://newlines.txt", want: val},
		{name: "file absent", source: "file://absent.txt", wantErr: `secret file "absent.txt": `},
		{name: "file empty", source: "file://empty.txt", wantErr: `secret file "empty.txt" is empty`},
		{name: "file of newlines", source: "file://blank.txt", wantErr: `secret file "blank.txt" is empty`},
		{name: "unknown scheme", source: "ftp://example.com/secret", wantErr: "the secret source is neither env://NAME nor file://path"},
		{name: "env without a name", source: "env://", wantErr: "the secret source is neither env://NAME nor file://path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := lane.ReadSecret(tt.source, env, root.ReadFile)
			if tt.wantErr != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tt.wantErr) {
					t.Fatalf("ReadSecret(%q) error = %v, want one starting %q", tt.source, err, tt.wantErr)
				}
				if strings.Contains(err.Error(), val) {
					t.Fatalf("ReadSecret(%q) error repeats the value", tt.source)
				}
				return
			}
			if err != nil || got.Expose() != tt.want {
				t.Fatalf("ReadSecret(%q) = %q, %v; want %q", tt.source, got.Expose(), err, tt.want)
			}
		})
	}
}

// TestReadSecrets pins that every declared secret is read, file:// through
// the lane root, and that the first secret in name order whose source does
// not deliver it fails the read with its name.
func TestReadSecrets(t *testing.T) {
	valA := randomHex(t)
	valB := randomHex(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte(valB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := openTestRoot(t, dir)
	env := lookup(map[string]string{"STRIKE_TEST_A": valA})
	tests := []struct {
		sources map[primitive.Identifier]lane.SecretSource
		want    map[primitive.Identifier]string
		name    string
		wantErr string
	}{
		{
			name:    "every source delivers",
			sources: map[primitive.Identifier]lane.SecretSource{"s-alpha": "env://STRIKE_TEST_A", "s-beta": "file://b.txt"},
			want:    map[primitive.Identifier]string{"s-alpha": valA, "s-beta": valB},
		},
		{
			name:    "the first failing name",
			sources: map[primitive.Identifier]lane.SecretSource{"s-alpha": "env://STRIKE_TEST_A", "s-beta": "env://STRIKE_TEST_UNSET", "s-gamma": "file://absent.txt"},
			wantErr: `secret "s-beta": env variable "STRIKE_TEST_UNSET" not set`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := lane.ReadSecrets(tt.sources, env, root)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("ReadSecrets error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || len(got) != len(tt.want) {
				t.Fatalf("ReadSecrets = %d secrets, %v; want %d", len(got), err, len(tt.want))
			}
			for name, want := range tt.want {
				if got[name].Expose() != want {
					t.Errorf("secret %q = %q, want %q", name, got[name].Expose(), want)
				}
			}
		})
	}
}

// TestResolveSecrets pins what a step receives of the secrets the run read:
// each secret it references, under the environment variable the reference
// names, and no secret it does not reference.
func TestResolveSecrets(t *testing.T) {
	valA := randomHex(t)
	valB := randomHex(t)
	read := map[primitive.Identifier]lane.SecretString{
		"s-alpha": lane.NewSecretString(valA),
		"s-beta":  lane.NewSecretString(valB),
	}
	tests := []struct {
		want map[string]string
		name string
		refs []lane.SecretRef
	}{
		{
			name: "every reference under its variable",
			refs: []lane.SecretRef{{Name: "s-alpha", Env: "OUT_A"}, {Name: "s-beta", Env: "OUT_B"}},
			want: map[string]string{"OUT_A": valA, "OUT_B": valB},
		},
		{
			name: "only what the step references",
			refs: []lane.SecretRef{{Name: "s-beta", Env: "OUT_B"}},
			want: map[string]string{"OUT_B": valB},
		},
		{
			name: "no reference",
			want: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := lane.ResolveSecrets(tt.refs, read)
			if len(got) != len(tt.want) {
				t.Fatalf("ResolveSecrets = %d secrets, want %d", len(got), len(tt.want))
			}
			for env, want := range tt.want {
				if got[env].Expose() != want {
					t.Errorf("%s = %q, want %q", env, got[env].Expose(), want)
				}
			}
		})
	}
}

func TestSecretStringRedacted(t *testing.T) {
	const redacted = "[REDACTED]"
	s := lane.NewSecretString("hunter2")

	if s.String() != redacted {
		t.Errorf("String() = %q, want %s", s.String(), redacted)
	}
	if got := s.String(); got != redacted {
		t.Errorf("String() via var = %q, want %s", got, redacted)
	}
	if fmt.Sprintf("%v", s) != redacted {
		t.Error("Sprintf with value verb leaks secret")
	}
	if fmt.Sprintf("%#v", s) != redacted {
		t.Error("Sprintf with GoString verb leaks secret")
	}
	if s.Expose() != "hunter2" {
		t.Errorf("Expose() = %q, want hunter2", s.Expose())
	}

	j, err := s.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != `"`+redacted+`"` {
		t.Errorf("MarshalJSON = %s, want %s", j, redacted)
	}

	txt, err := s.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(txt) != redacted {
		t.Errorf("MarshalText = %s, want %s", txt, redacted)
	}
}
