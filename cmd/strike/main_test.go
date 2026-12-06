package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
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
