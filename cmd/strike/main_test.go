package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
)

// TestCmdRunValidatesTheLaneFirst pins that a run reads and validates its
// lane before it reaches the engine: a lane path that names no file fails the
// run on that path, and a lane file that does not parse fails it on the
// parse. The source date is parsed before cmdRun is called. No case reaches
// an engine.
func TestCmdRunValidatesTheLaneFirst(t *testing.T) {
	dir := t.TempDir()
	unparsable := filepath.Join(dir, "unparsable.yaml")
	if err := os.WriteFile(unparsable, []byte("steps: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "absent lane", path: filepath.Join(dir, "absent.yaml"), want: "absent.yaml"},
		{name: "unparsable lane", path: unparsable, want: "yaml parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cmdRun(context.Background(), tt.path, nil, clock.Unix(0, 0).UTC())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want an error containing %q", err, tt.want)
			}
		})
	}
}
