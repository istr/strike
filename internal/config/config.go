// Package config parses what strike reads from its command line and its
// environment, once, when strike starts. The entry point hands each value to
// the component that uses it, and no package below it reads the environment
// (ADR-049). A variable that is set but empty is an error, never the same
// input as an unset one.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/istr/strike/internal/clock"
)

// ErrUsage is the error of a command line that names no command or an
// unknown one, or that asks verify for help with -h or -help; the caller
// prints the usage.
var ErrUsage = errors.New("no command, an unknown command, or a request for help")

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
	// Verify holds the subject and the flags of verify. It is unset for run,
	// validate and dag.
	Verify Verify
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

// Verify holds the subject and the flags of verify. A string field is unset
// when its flag is.
type Verify struct {
	SubjectRef    string // the subject, image@digest: the one argument after the flags
	Identity      string // --identity (UC1): the expected signer identity
	Issuer        string // --issuer (UC1): the expected OIDC issuer
	TrustRootRef  string // --trust-root-ref: a digest-pinned OCI image whose sole layer is a trusted_root.json
	LaneFile      string // --lane (UC2): the lane file the verification takes as its policy; unset selects UC1
	RegistryToken string // --registry-token: the source of a registry token, env://NAME or file://path; unset reads anonymously
	DeployStep    string // --deploy-step (UC2): the registry deploy the registry token is for
	RegistryCA    string // --registry-ca (UC1): file://path of the root CA certificate the subject's registry presents
	NoEngineTrust bool   // --no-engine-trust: the engine-dependent layer does not gate
}

// Parse reads the command line args, without the program name, and the
// environment environ, in the form os.Environ returns. strike calls it once,
// when it starts.
func Parse(args, environ []string) (Config, error) {
	if len(args) == 0 {
		return Config{}, ErrUsage
	}
	c := Config{Command: args[0]}
	var err error
	switch rest := args[1:]; c.Command {
	case "verify":
		if c.Verify, err = parseVerify(rest); err != nil {
			return Config{}, err
		}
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
	if c.Engine, err = parseEngine(c.env); err != nil {
		return Config{}, err
	}
	if c.SourceDate, err = sourceDate(c.env); err != nil {
		return Config{}, err
	}
	return c, nil
}

// parseVerify reads the arguments after verify: its flags, then the subject,
// image@digest, the one argument after them. A flag that is set but empty is
// an error that names it, found by visiting the flags the arguments set, and
// so is an empty subject; -h and -help ask for the usage. The flag set prints
// nothing: the caller prints the error or the usage.
func parseVerify(args []string) (Verify, error) {
	var v Verify
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&v.Identity, "identity", "", "")
	fs.StringVar(&v.Issuer, "issuer", "", "")
	fs.StringVar(&v.TrustRootRef, "trust-root-ref", "", "")
	fs.StringVar(&v.LaneFile, "lane", "", "")
	fs.StringVar(&v.RegistryToken, "registry-token", "", "")
	fs.StringVar(&v.DeployStep, "deploy-step", "", "")
	fs.StringVar(&v.RegistryCA, "registry-ca", "", "")
	fs.Var((*bareFlag)(&v.NoEngineTrust), "no-engine-trust", "")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return Verify{}, ErrUsage
	}
	if err != nil {
		return Verify{}, err
	}
	fs.Visit(func(f *flag.Flag) {
		if err == nil && f.Value.String() == "" {
			err = fmt.Errorf("--%s is set but empty", f.Name)
		}
	})
	if err != nil {
		return Verify{}, err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return Verify{}, fmt.Errorf("verify takes one subject argument, not %d", len(rest))
	}
	if rest[0] == "" {
		return Verify{}, errors.New("the subject argument is empty")
	}
	v.SubjectRef = rest[0]
	return v, nil
}

// bareFlag is the value of a flag that has one form: written bare, it is
// true, and absent, false. The flag package hands the bare form to Set as
// "true", so --flag=true cannot be told from it and is accepted; every other
// value is refused.
type bareFlag bool

// IsBoolFlag lets the flag be written without a value.
func (b *bareFlag) IsBoolFlag() bool { return true }

// String returns the value; the flag package may call it on a nil receiver.
func (b *bareFlag) String() string { return strconv.FormatBool(b != nil && bool(*b)) }

// Set takes the value the flag package hands over for the bare form.
func (b *bareFlag) Set(s string) error {
	if s != "true" {
		return errors.New("the flag is written bare, without a value")
	}
	*b = true
	return nil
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
