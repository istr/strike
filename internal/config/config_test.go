package config_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/config"
)

// TestParseCommandLine pins the command line: a command and at most one lane
// file for run, validate and dag, lane.yaml without one; no command or an
// unknown one is a usage error, and an empty lane file argument is an error.
// TestParseVerify pins the arguments of verify.
func TestParseCommandLine(t *testing.T) {
	tests := []struct {
		name      string
		wantErr   string
		wantFile  string
		args      []string
		wantUsage bool
	}{
		{name: "no command", args: nil, wantUsage: true},
		{name: "unknown command", args: []string{"build"}, wantUsage: true},
		{name: "run without a lane file", args: []string{"run"}, wantFile: "lane.yaml"},
		{name: "validate with a lane file", args: []string{"validate", "ci/lane.yaml"}, wantFile: "ci/lane.yaml"},
		{name: "dag with an empty lane file", args: []string{"dag", ""}, wantErr: "the lane file argument is empty"},
		{name: "run with two lane files", args: []string{"run", "a.yaml", "b.yaml"}, wantErr: "run takes one lane file argument, not 2"},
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
			if got.Command != tt.args[0] || got.LaneFile != tt.wantFile {
				t.Errorf("Parse(%q) = command %q, lane file %q; want %q, %q",
					tt.args, got.Command, got.LaneFile, tt.args[0], tt.wantFile)
			}
		})
	}
}

// TestParseVerify pins the arguments of verify: its flags, then exactly one
// subject. A flag that is set but empty and an empty subject are errors that
// name them, the first empty flag in name order is the one named, an error
// of the flag set is returned as it is, and -h and -help are a usage error.
// --no-engine-trust is written bare; the flag set hands --no-engine-trust=true
// over as the bare form, and every other value is refused.
func TestParseVerify(t *testing.T) {
	subject := "registry.example.com/app@sha256:" + strings.Repeat("0", 64)
	root := "registry.example.com/root@sha256:" + strings.Repeat("1", 64)
	source := "env://STRIKE_TEST_REGISTRY_TOKEN"
	tests := []struct {
		name      string
		wantErr   string
		args      []string
		want      config.Verify
		wantUsage bool
	}{
		{name: "subject only", args: []string{subject}, want: config.Verify{SubjectRef: subject}},
		{
			name: "every flag",
			args: []string{
				"--identity", "https://ci.example.com/build",
				"--issuer", "https://issuer.example.com",
				"--trust-root-ref", root,
				"--lane", "ci/lane.yaml",
				"--registry-token", source,
				"--deploy-step", "deploy",
				"--registry-ca", "file://root.pem",
				"--no-engine-trust",
				subject,
			},
			want: config.Verify{
				SubjectRef:    subject,
				Identity:      "https://ci.example.com/build",
				Issuer:        "https://issuer.example.com",
				TrustRootRef:  root,
				LaneFile:      "ci/lane.yaml",
				RegistryToken: source,
				DeployStep:    "deploy",
				RegistryCA:    "file://root.pem",
				NoEngineTrust: true,
			},
		},
		{name: "bare flag written true", args: []string{"--no-engine-trust=true", subject}, want: config.Verify{SubjectRef: subject, NoEngineTrust: true}},
		{name: "bare flag written false", args: []string{"--no-engine-trust=false", subject}, wantErr: `invalid boolean value "false" for -no-engine-trust: the flag is written bare, without a value`},
		{name: "bare flag written 1", args: []string{"--no-engine-trust=1", subject}, wantErr: `invalid boolean value "1" for -no-engine-trust: the flag is written bare, without a value`},
		{name: "empty flag", args: []string{"--lane", "", subject}, wantErr: "--lane is set but empty"},
		{name: "empty flag after an equals sign", args: []string{"--registry-token=", subject}, wantErr: "--registry-token is set but empty"},
		{name: "first empty flag in name order", args: []string{"--trust-root-ref=", "--deploy-step=", subject}, wantErr: "--deploy-step is set but empty"},
		{name: "unknown flag", args: []string{"--trust-root", root, subject}, wantErr: "flag provided but not defined: -trust-root"},
		{name: "flag without a value", args: []string{"--lane"}, wantErr: "flag needs an argument: -lane"},
		{name: "no subject", args: nil, wantErr: "verify takes one subject argument, not 0"},
		{name: "two subjects", args: []string{subject, subject}, wantErr: "verify takes one subject argument, not 2"},
		{name: "flag after the subject", args: []string{subject, "--no-engine-trust"}, wantErr: "verify takes one subject argument, not 2"},
		{name: "empty subject", args: []string{""}, wantErr: "the subject argument is empty"},
		{name: "help", args: []string{"-h"}, wantUsage: true},
		{name: "long help before a subject", args: []string{"--help", subject}, wantUsage: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse(append([]string{"verify"}, tt.args...), nil)
			switch {
			case tt.wantUsage:
				if !errors.Is(err, config.ErrUsage) {
					t.Fatalf("Parse(verify %q) error = %v, want ErrUsage", tt.args, err)
				}
				return
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Parse(verify %q) error = %v, want %q", tt.args, err, tt.wantErr)
				}
				return
			case err != nil:
				t.Fatalf("Parse(verify %q): %v", tt.args, err)
			}
			if got.Verify != tt.want {
				t.Errorf("Parse(verify %q).Verify = %+v, want %+v", tt.args, got.Verify, tt.want)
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
	cfg, err := config.Parse([]string{"validate"}, []string{"STRIKE_TEST_TOKEN=abc", "STRIKE_TEST_EMPTY="})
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
