// Package config parses what strike reads from its command line and its
// environment, once, when strike starts. The entry point hands each value to
// the component that uses it, and no package below it reads the environment
// (ADR-049). A variable that is set but empty is an error, never the same
// input as an unset one.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/istr/strike/internal/clock"
)

// ErrUsage is the error of a command line that names no command or an
// unknown one; the caller prints the usage.
var ErrUsage = errors.New("no command or an unknown command")

// Config is what strike reads from its command line and its environment.
type Config struct {
	// env is the environment Parse read; Lookup serves the values a lane
	// names from it, so nothing reads the environment a second time.
	env map[string]string
	// SourceDate is the time strike stamps into reproducible artifact
	// content: SOURCE_DATE_EPOCH as clock.Reproducible bounds it, the Unix
	// epoch when the variable is unset (ADR-015).
	SourceDate clock.Time
	// Command is run, validate, dag or verify.
	Command string
	// LaneFile is the lane file run, validate and dag read: the one argument
	// after the command, lane.yaml without one. It is unset for verify.
	LaneFile string
	// Engine holds the settings strike reaches the container engine with.
	Engine Engine
	// VerifyArgs are the arguments after verify, which its flag set parses.
	VerifyArgs []string
}

// Engine holds the settings strike reaches the container engine with. A
// string field is unset when its variable is.
type Engine struct {
	Host       string // CONTAINER_HOST: the engine address; unset discovers the socket
	RuntimeDir string // XDG_RUNTIME_DIR: where the rootless sockets are looked for
	TLSCA      string // CONTAINER_TLS_CA: the CA a TCP engine is verified against; unset uses the system store
	TLSCert    string // CONTAINER_TLS_CERT: the client certificate of mutual TLS, set together with TLSKey
	TLSKey     string // CONTAINER_TLS_KEY: the client key of mutual TLS, set together with TLSCert
	Audit      bool   // STRIKE_AUDIT=1: every engine request and response is logged (ADR-014)
}

// Parse reads the command line args, without the program name, and the
// environment environ, in the form os.Environ returns. strike calls it once,
// when it starts.
func Parse(args, environ []string) (Config, error) {
	if len(args) == 0 {
		return Config{}, ErrUsage
	}
	c := Config{Command: args[0]}
	switch rest := args[1:]; c.Command {
	case "verify":
		c.VerifyArgs = rest
	case "run", "validate", "dag":
		switch len(rest) {
		case 0:
			c.LaneFile = "lane.yaml"
		case 1:
			if rest[0] == "" {
				return Config{}, errors.New("the lane file argument is empty")
			}
			c.LaneFile = rest[0]
		default:
			return Config{}, fmt.Errorf("%s takes one lane file argument, not %d", c.Command, len(rest))
		}
	default:
		return Config{}, ErrUsage
	}
	c.env = envMap(environ)
	var err error
	if c.Engine, err = parseEngine(c.env); err != nil {
		return Config{}, err
	}
	if c.SourceDate, err = sourceDate(c.env); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Lookup returns the value of the variable name in the environment Parse
// read, and whether it is set. It serves the values a lane or a flag names,
// the sources of secrets among them, which are known only after the command
// line is parsed (ADR-049).
func (c Config) Lookup(name string) (string, bool) {
	value, set := c.env[name]
	return value, set
}

// ParseEngine reads the engine settings from environ, in the form os.Environ
// returns, as Parse does. It serves the test scaffolding and the tools that
// reach the engine without the strike command line.
func ParseEngine(environ []string) (Engine, error) {
	return parseEngine(envMap(environ))
}

// parseEngine reads the engine settings. A client certificate and its key are
// set together or not at all, and STRIKE_AUDIT is unset or 1.
func parseEngine(env map[string]string) (Engine, error) {
	var e Engine
	var audit string
	for _, v := range []struct {
		dst  *string
		name string
	}{
		{&e.Host, "CONTAINER_HOST"},
		{&e.RuntimeDir, "XDG_RUNTIME_DIR"},
		{&e.TLSCA, "CONTAINER_TLS_CA"},
		{&e.TLSCert, "CONTAINER_TLS_CERT"},
		{&e.TLSKey, "CONTAINER_TLS_KEY"},
		{&audit, "STRIKE_AUDIT"},
	} {
		value, err := get(env, v.name)
		if err != nil {
			return Engine{}, err
		}
		*v.dst = value
	}
	if (e.TLSCert == "") != (e.TLSKey == "") {
		return Engine{}, errors.New("CONTAINER_TLS_CERT and CONTAINER_TLS_KEY are set together or not at all")
	}
	if audit != "" && audit != "1" {
		return Engine{}, errors.New("STRIKE_AUDIT is set and is not 1")
	}
	e.Audit = audit == "1"
	return e, nil
}

// sourceDate reads SOURCE_DATE_EPOCH, a count of seconds written in decimal
// digits without sign or leading zero, as "date +%s" prints it, and turns it
// into the time to stamp through clock.Reproducible, which bounds it. Unset,
// it is the Unix epoch.
func sourceDate(env map[string]string) (clock.Time, error) {
	s, err := get(env, "SOURCE_DATE_EPOCH")
	if err != nil {
		return clock.Time{}, err
	}
	var n int64
	if s != "" {
		n, err = strconv.ParseInt(s, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != s {
			return clock.Time{}, errors.New("SOURCE_DATE_EPOCH is set and is not a count of seconds in decimal digits without sign or leading zero")
		}
	}
	t, err := clock.Reproducible(n)
	if err != nil {
		return clock.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
	}
	return t, nil
}

// get returns the value of the variable name, "" when it is unset. A set but
// empty value is an error that names the variable.
func get(env map[string]string, name string) (string, error) {
	value, set := env[name]
	if set && value == "" {
		return "", fmt.Errorf("%s is set but empty", name)
	}
	return value, nil
}

// envMap turns environ, in the form os.Environ returns, into a map from name
// to value.
func envMap(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		if name, value, ok := strings.Cut(kv, "="); ok {
			env[name] = value
		}
	}
	return env
}
