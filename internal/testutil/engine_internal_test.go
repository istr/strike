package testutil

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEngineConfig pins what decides whether integration tests run:
// STRIKE_INTEGRATION unset or 1 runs them with the engine settings strike
// would read, 0 skips them, and every other value of STRIKE_INTEGRATION, a set
// but empty one included, is an error, as are engine settings strike rejects.
func TestEngineConfig(t *testing.T) {
	tests := []struct {
		name        string
		integration string
		host        string
		unset       bool
		wantRun     bool
		wantErr     bool
	}{
		{name: "unset", unset: true, host: "unix:///run/test.sock", wantRun: true},
		{name: "one", integration: "1", host: "unix:///run/test.sock", wantRun: true},
		{name: "zero", integration: "0", host: "unix:///run/test.sock"},
		{name: "empty", integration: "", host: "unix:///run/test.sock", wantErr: true},
		{name: "other", integration: "yes", host: "unix:///run/test.sock", wantErr: true},
		{name: "empty engine host", integration: "1", host: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CONTAINER_HOST", tt.host)
			t.Setenv("STRIKE_INTEGRATION", tt.integration)
			if tt.unset {
				if err := os.Unsetenv("STRIKE_INTEGRATION"); err != nil {
					t.Fatal(err)
				}
			}
			cfg, run, err := engineConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("engineConfig() = %+v, %v, nil; want an error", cfg, run)
				}
				return
			}
			if err != nil || run != tt.wantRun {
				t.Fatalf("engineConfig() run = %v, err = %v; want %v, nil", run, err, tt.wantRun)
			}
			if run && cfg.Host != tt.host {
				t.Errorf("engineConfig() host = %q, want %q", cfg.Host, tt.host)
			}
		})
	}
}

// TestEngineClient pins that the engine client dials the unix socket
// CONTAINER_HOST names: a request through it fails at that path, which here
// is absent or no socket.
func TestEngineClient(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent.sock")
	tests := []struct {
		name    string
		sock    string
		wantErr string
	}{
		{name: "absent socket", sock: absent, wantErr: absent},
		{name: "plain file", sock: plain, wantErr: "not a unix socket"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CONTAINER_HOST", "unix://"+tt.sock)
			t.Setenv("STRIKE_INTEGRATION", "1")
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://d/_ping", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := EngineClient(t).Do(req)
			if err == nil {
				if cErr := resp.Body.Close(); cErr != nil {
					t.Logf("response body: close: %v", cErr)
				}
				t.Fatal("a request through the engine client reached an engine; want a dial error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
