package lane

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/istr/strike/internal/primitive"
)

// SecretString holds a sensitive value that is redacted in all string
// representations. This prevents accidental leakage through logging,
// JSON serialization, and error messages.
type SecretString struct {
	value string
}

// Compile-time interface satisfaction checks. These ensure SecretString
// always implements the interfaces that prevent accidental leakage.
var (
	_ fmt.Stringer           = SecretString{}
	_ fmt.GoStringer         = SecretString{}
	_ encoding.TextMarshaler = SecretString{}
	_ json.Marshaler         = SecretString{}
)

// NewSecretString wraps a plaintext value.
func NewSecretString(value string) SecretString {
	return SecretString{value: value}
}

// Expose returns the plaintext value. Call only when passing to a container
// environment variable, a cryptographic operation, or the peer the token
// authenticates to.
func (s SecretString) Expose() string {
	return s.value
}

// String implements fmt.Stringer. Always returns [REDACTED].
func (s SecretString) String() string { return "[REDACTED]" }

// GoString implements fmt.GoStringer. Always returns [REDACTED].
func (s SecretString) GoString() string { return "[REDACTED]" }

// MarshalText implements encoding.TextMarshaler. Always returns [REDACTED].
func (s SecretString) MarshalText() ([]byte, error) {
	return []byte("[REDACTED]"), nil
}

// MarshalJSON implements json.Marshaler. Always returns "[REDACTED]".
func (s SecretString) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

// ReadSecret reads the secret value source names: env://NAME through env,
// the lookup into the environment strike read when it started, and
// file://path through read, with its trailing newlines dropped. A variable
// that is set but empty, and a file that is empty without its trailing
// newlines, are errors (ADR-049). An error names the source and never repeats
// a value; a source of neither form is not echoed, because a caller may have
// given the value itself.
func ReadSecret(source SecretSource, env func(string) (string, bool), read func(string) ([]byte, error)) (SecretString, error) {
	if name, ok := strings.CutPrefix(string(source), "env://"); ok && name != "" {
		value, set := env(name)
		switch {
		case !set:
			return SecretString{}, fmt.Errorf("env variable %q not set", name)
		case value == "":
			return SecretString{}, fmt.Errorf("env variable %q is set but empty", name)
		}
		return NewSecretString(value), nil
	}
	if path, ok := strings.CutPrefix(string(source), "file://"); ok && path != "" {
		data, err := read(path)
		if err != nil {
			return SecretString{}, fmt.Errorf("secret file %q: %w", path, err)
		}
		value := strings.TrimRight(string(data), "\n")
		if value == "" {
			return SecretString{}, fmt.Errorf("secret file %q is empty", path)
		}
		return NewSecretString(value), nil
	}
	return SecretString{}, errors.New("the secret source is neither env://NAME nor file://path; a secret is never given as a value")
}

// ReadSecrets reads every secret the lane declares, once, after the lane is
// read and before its first step: a file:// source through root, the lane
// directory, and an env:// source through env. A declared secret its source
// does not deliver fails the run before any step starts (ADR-049). The
// secrets are read in the order of their names, so the first error is the
// same on every run.
func ReadSecrets(sources map[primitive.Identifier]SecretSource, env func(string) (string, bool), root *os.Root) (map[primitive.Identifier]SecretString, error) {
	secrets := make(map[primitive.Identifier]SecretString, len(sources))
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		value, err := ReadSecret(sources[name], env, root.ReadFile)
		if err != nil {
			return nil, fmt.Errorf("secret %q: %w", name, err)
		}
		secrets[name] = value
	}
	return secrets, nil
}

// ResolveSecrets returns the secrets a step references, each under the
// environment variable its reference names, taken from read, the secrets the
// run read before its first step. A step receives the secrets it references
// and no other; lane validation keeps every reference declared (ADR-049).
func ResolveSecrets(refs []SecretRef, read map[primitive.Identifier]SecretString) map[string]SecretString {
	secrets := make(map[string]SecretString, len(refs))
	for _, ref := range refs {
		secrets[ref.Env] = read[ref.Name]
	}
	return secrets
}
