package testutil

import (
	"os"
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
