package config_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/config"
)

// TestParseCommandLine pins the command line: a command and at most one lane
// file for run, validate and dag, lane.yaml without one; every argument after
// verify for its flag set; no command or an unknown one is a usage error, and
// an empty lane file argument is an error.
func TestParseCommandLine(t *testing.T) {
	tests := []struct {
		name       string
		wantErr    string
		wantFile   string
		args       []string
		wantVerify []string
		wantUsage  bool
	}{
		{name: "no command", args: nil, wantUsage: true},
		{name: "unknown command", args: []string{"build"}, wantUsage: true},
		{name: "run without a lane file", args: []string{"run"}, wantFile: "lane.yaml"},
		{name: "validate with a lane file", args: []string{"validate", "ci/lane.yaml"}, wantFile: "ci/lane.yaml"},
		{name: "dag with an empty lane file", args: []string{"dag", ""}, wantErr: "the lane file argument is empty"},
		{name: "run with two lane files", args: []string{"run", "a.yaml", "b.yaml"}, wantErr: "run takes one lane file argument, not 2"},
		{name: "verify", args: []string{"verify", "--lane", "lane.yaml", "image@sha256:00"}, wantVerify: []string{"--lane", "lane.yaml", "image@sha256:00"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse(tt.args, nil)
			switch {
			case tt.wantUsage:
				if !errors.Is(err, config.ErrUsage) {
					t.Fatalf("Parse(%q) error = %v, want ErrUsage", tt.args, err)
				}
				return
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Parse(%q) error = %v, want %q", tt.args, err, tt.wantErr)
				}
				return
			case err != nil:
				t.Fatalf("Parse(%q): %v", tt.args, err)
			}
			if got.Command != tt.args[0] || got.LaneFile != tt.wantFile || !slices.Equal(got.VerifyArgs, tt.wantVerify) {
				t.Errorf("Parse(%q) = command %q, lane file %q, verify args %q; want %q, %q, %q",
					tt.args, got.Command, got.LaneFile, got.VerifyArgs, tt.args[0], tt.wantFile, tt.wantVerify)
			}
		})
	}
}

// TestParseEngine pins the engine settings: every variable is read as set,
// and a set but empty one is an error naming it; a client certificate and
// its key are set together or not at all; STRIKE_AUDIT is unset or 1. An
// entry without "=" names no variable.
func TestParseEngine(t *testing.T) {
	full := config.Engine{
		Host:       "https://engine.example:8443",
		RuntimeDir: "/run/user/1000",
		TLSCA:      "/etc/strike/ca.crt",
		TLSCert:    "/etc/strike/client.crt",
		TLSKey:     "/etc/strike/client.key",
		Audit:      true,
	}
	tests := []struct {
		name    string
		wantErr string
		environ []string
		want    config.Engine
	}{
		{name: "unset", environ: []string{"HOME=/home/strike", "NOEQUALS"}},
		{
			name: "all set",
			environ: []string{
				"CONTAINER_HOST=https://engine.example:8443",
				"XDG_RUNTIME_DIR=/run/user/1000",
				"CONTAINER_TLS_CA=/etc/strike/ca.crt",
				"CONTAINER_TLS_CERT=/etc/strike/client.crt",
				"CONTAINER_TLS_KEY=/etc/strike/client.key",
				"STRIKE_AUDIT=1",
			},
			want: full,
		},
		{name: "empty host", environ: []string{"CONTAINER_HOST="}, wantErr: "CONTAINER_HOST is set but empty"},
		{name: "empty runtime dir", environ: []string{"XDG_RUNTIME_DIR="}, wantErr: "XDG_RUNTIME_DIR is set but empty"},
		{name: "empty CA", environ: []string{"CONTAINER_TLS_CA="}, wantErr: "CONTAINER_TLS_CA is set but empty"},
		{name: "empty certificate", environ: []string{"CONTAINER_TLS_CERT=", "CONTAINER_TLS_KEY=/k"}, wantErr: "CONTAINER_TLS_CERT is set but empty"},
		{name: "empty key", environ: []string{"CONTAINER_TLS_CERT=/c", "CONTAINER_TLS_KEY="}, wantErr: "CONTAINER_TLS_KEY is set but empty"},
		{name: "empty audit", environ: []string{"STRIKE_AUDIT="}, wantErr: "STRIKE_AUDIT is set but empty"},
		{name: "certificate without key", environ: []string{"CONTAINER_TLS_CERT=/c"}, wantErr: "CONTAINER_TLS_CERT and CONTAINER_TLS_KEY are set together or not at all"},
		{name: "key without certificate", environ: []string{"CONTAINER_TLS_KEY=/k"}, wantErr: "CONTAINER_TLS_CERT and CONTAINER_TLS_KEY are set together or not at all"},
		{name: "audit not 1", environ: []string{"STRIKE_AUDIT=yes"}, wantErr: "STRIKE_AUDIT is set and is not 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.ParseEngine(tt.environ)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("ParseEngine(%q) error = %v, want %q", tt.environ, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseEngine(%q): %v", tt.environ, err)
			}
			if got != tt.want {
				t.Errorf("ParseEngine(%q) = %+v, want %+v", tt.environ, got, tt.want)
			}
		})
	}
}

// TestParseSourceDate pins SOURCE_DATE_EPOCH: unset is the Unix epoch, a
// count of seconds written as "date +%s" prints it is that second, both in
// UTC, and every other value, a set but empty one included, is an error that
// names the variable; no malformed value becomes the epoch (ADR-059 D7).
func TestParseSourceDate(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		want    int64
		wantErr bool
	}{
		{name: "unset", environ: nil, want: 0},
		{name: "empty", environ: []string{"SOURCE_DATE_EPOCH="}, wantErr: true},
		{name: "zero", environ: []string{"SOURCE_DATE_EPOCH=0"}, want: 0},
		{name: "seconds", environ: []string{"SOURCE_DATE_EPOCH=1700000000"}, want: 1700000000},
		{name: "last second of RFC 3339", environ: []string{"SOURCE_DATE_EPOCH=253402300799"}, want: 253402300799},
		{name: "first second past RFC 3339", environ: []string{"SOURCE_DATE_EPOCH=253402300800"}, wantErr: true},
		{name: "past int64", environ: []string{"SOURCE_DATE_EPOCH=9223372036854775808"}, wantErr: true},
		{name: "negative", environ: []string{"SOURCE_DATE_EPOCH=-1"}, wantErr: true},
		{name: "negative zero", environ: []string{"SOURCE_DATE_EPOCH=-0"}, wantErr: true},
		{name: "plus sign", environ: []string{"SOURCE_DATE_EPOCH=+1"}, wantErr: true},
		{name: "leading zero", environ: []string{"SOURCE_DATE_EPOCH=01"}, wantErr: true},
		{name: "double zero", environ: []string{"SOURCE_DATE_EPOCH=00"}, wantErr: true},
		{name: "fraction", environ: []string{"SOURCE_DATE_EPOCH=1.5"}, wantErr: true},
		{name: "exponent", environ: []string{"SOURCE_DATE_EPOCH=1e9"}, wantErr: true},
		{name: "hexadecimal", environ: []string{"SOURCE_DATE_EPOCH=0x10"}, wantErr: true},
		{name: "underscore", environ: []string{"SOURCE_DATE_EPOCH=1_000"}, wantErr: true},
		{name: "surrounding space", environ: []string{"SOURCE_DATE_EPOCH= 1 "}, wantErr: true},
		{name: "word", environ: []string{"SOURCE_DATE_EPOCH=tomorrow"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse([]string{"validate"}, tt.environ)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "SOURCE_DATE_EPOCH") {
					t.Fatalf("Parse error = %v, want an error naming SOURCE_DATE_EPOCH", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			want := clock.Unix(tt.want, 0).UTC()
			if !got.SourceDate.Equal(want) || got.SourceDate.Location() != want.Location() {
				t.Errorf("SourceDate = %v, want %v", got.SourceDate, want)
			}
		})
	}
}

// TestLookup pins that Lookup serves the environment Parse read: a set
// variable with its value, a set but empty one as set, and an unset one as
// unset.
func TestLookup(t *testing.T) {
	cfg, err := config.Parse([]string{"verify"}, []string{"STRIKE_TEST_TOKEN=abc", "STRIKE_TEST_EMPTY="})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tests := []struct {
		name    string
		want    string
		wantSet bool
	}{
		{name: "STRIKE_TEST_TOKEN", want: "abc", wantSet: true},
		{name: "STRIKE_TEST_EMPTY", want: "", wantSet: true},
		{name: "STRIKE_TEST_UNSET", want: "", wantSet: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, set := cfg.Lookup(tt.name)
			if got != tt.want || set != tt.wantSet {
				t.Errorf("Lookup(%q) = %q, %v; want %q, %v", tt.name, got, set, tt.want, tt.wantSet)
			}
		})
	}
}

// TestParseReadsTheEngineSettings pins that Parse reads the engine settings
// as ParseEngine does and fails on the same input.
func TestParseReadsTheEngineSettings(t *testing.T) {
	tests := []struct {
		name    string
		wantErr string
		environ []string
		want    config.Engine
	}{
		{
			name:    "set",
			environ: []string{"CONTAINER_HOST=unix:///run/podman.sock", "STRIKE_AUDIT=1"},
			want:    config.Engine{Host: "unix:///run/podman.sock", Audit: true},
		},
		{name: "empty host", environ: []string{"CONTAINER_HOST="}, wantErr: "CONTAINER_HOST is set but empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse([]string{"run"}, tt.environ)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Parse error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got.Engine != tt.want {
				t.Errorf("Engine = %+v, want %+v", got.Engine, tt.want)
			}
		})
	}
}
