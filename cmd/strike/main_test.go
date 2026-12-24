package main

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
)

// lookupIn returns a lookup into env, the way Config.Lookup serves the
// environment strike read when it started.
func lookupIn(env map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, set := env[name]
		return value, set
	}
}

// TestCmdRunChecksTheLaneAndItsSecretsFirst pins that a run reads and
// validates its lane, then reads every secret it declares and checks the
// tokens, before it dials a resolver or reaches the engine: a lane path that
// names no file fails the run on that path, a lane file that does not parse
// fails it on the parse, and a secret its source does not deliver or a token
// that fails its check fails it on that secret (ADR-049, ADR-058 D4). The
// source date is parsed before cmdRun is called. No case reaches a resolver
// or an engine.
func TestCmdRunChecksTheLaneAndItsSecretsFirst(t *testing.T) {
	dir := t.TempDir()
	unparsable := filepath.Join(dir, "unparsable.yaml")
	if err := os.WriteFile(unparsable, []byte("steps: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := "../../internal/lane/testdata/valid_deploy_minimal.yaml"
	registryToken := unsignedToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1600}`)
	tests := []struct {
		env  map[string]string
		name string
		path string
		want string
	}{
		{name: "absent lane", path: filepath.Join(dir, "absent.yaml"), want: "absent.yaml"},
		{name: "unparsable lane", path: unparsable, want: "yaml parse"},
		{
			name: "builder token unset",
			path: valid,
			env:  map[string]string{"REGISTRY_ID_TOKEN": registryToken},
			want: `secret "builder-token": env variable "SIGSTORE_ID_TOKEN" not set`,
		},
		{
			name: "registry token over the bound",
			path: valid,
			env: map[string]string{
				"SIGSTORE_ID_TOKEN": unsignedToken(`{"iss":"https://idp.example.com","iat":1000,"exp":1600}`),
				"REGISTRY_ID_TOKEN": unsignedToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1901}`),
			},
			want: "exceeds the 900s bound",
		},
		{
			name: "builder token of another issuer",
			path: valid,
			env: map[string]string{
				"SIGSTORE_ID_TOKEN": unsignedToken(`{"iss":"https://evil.example","iat":1000,"exp":1600}`),
				"REGISTRY_ID_TOKEN": registryToken,
			},
			want: "does not match the lane-declared issuer",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cmdRun(context.Background(), tt.path, nil, clock.Unix(0, 0).UTC(), lookupIn(tt.env))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

// TestReadCredentialsReadsTheAgentSocketOfAnSSHLane pins when a run reads
// SSH_AUTH_SOCK: a lane with an ssh peer needs it set and not empty, and the
// run fails on it before its first step; a lane without one does not read it
// (ADR-038 D3).
func TestReadCredentialsReadsTheAgentSocketOfAnSSHLane(t *testing.T) {
	tokens := map[string]string{
		"SIGSTORE_ID_TOKEN": unsignedToken(`{"iss":"https://idp.example.com","iat":1000,"exp":1600}`),
		"REGISTRY_ID_TOKEN": unsignedToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1600}`),
	}
	withAgent := func(sock string) map[string]string {
		env := maps.Clone(tokens)
		env["SSH_AUTH_SOCK"] = sock
		return env
	}
	sshLane := "../../internal/lane/testdata/peers/valid_ssh_known_hosts.yaml"
	tests := []struct {
		env     map[string]string
		name    string
		path    string
		want    string
		wantErr string
	}{
		{name: "no ssh peer", path: "../../internal/lane/testdata/valid_deploy_minimal.yaml", env: tokens},
		{
			name:    "unset",
			path:    sshLane,
			env:     tokens,
			wantErr: `step "clone": ssh peer "git.example.com" declared but SSH_AUTH_SOCK not set in strike process environment`,
		},
		{
			name:    "set but empty",
			path:    sshLane,
			env:     withAgent(""),
			wantErr: `step "clone": ssh peer "git.example.com" declared but SSH_AUTH_SOCK set but empty in strike process environment`,
		},
		{name: "set", path: sshLane, env: withAgent("/run/user/1000/agent.sock"), want: "/run/user/1000/agent.sock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp, err := lane.NewFilePath(tt.path)
			if err != nil {
				t.Fatal(err)
			}
			p, _, _, err := lane.Parse(fp)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, agentSock, err := readCredentials(p, filepath.Dir(fp.String()), lookupIn(tt.env))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want an error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || agentSock != tt.want {
				t.Fatalf("agent socket = %q, err = %v; want %q, nil", agentSock, err, tt.want)
			}
		})
	}
}

// TestInitFront asserts that the front of a lane without an ssh peer has no
// host key, and that the front of a lane with one has a key of every type.
func TestInitFront(t *testing.T) {
	tests := []struct {
		name    string
		want    int
		sshPeer bool
	}{
		{name: "without an ssh peer"},
		{name: "with an ssh peer", sshPeer: true, want: 9},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft, cleanup, err := initFront(context.Background(), tt.sshPeer, endpoint.FullAlgorithmPolicy())
			if err != nil {
				t.Fatalf("initFront: %v", err)
			}
			defer cleanup()
			if got := len(ft.HostKeyPublic()); got != tt.want {
				t.Errorf("host keys = %d, want %d", got, tt.want)
			}
		})
	}
}
