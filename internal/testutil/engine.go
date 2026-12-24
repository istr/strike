package testutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/istr/strike/internal/config"
	"github.com/istr/strike/internal/container"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/transport"
)

// RequireEngine returns a live container.Engine for an integration test.
//
// STRIKE_INTEGRATION=0 skips the test -- the sanctioned opt-out -- and an
// unset STRIKE_INTEGRATION or STRIKE_INTEGRATION=1 runs it; every other value
// fails it. A run needs the engine: an unreachable or unresponsive engine is a
// hard failure carrying the opt-out hint, so the operator either provides the
// engine or opts out explicitly instead of reading a bare error. The engine
// settings are read from the environment as strike reads them.
func RequireEngine(t *testing.T) container.Engine {
	t.Helper()
	cfg, run, err := engineConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !run {
		t.Skip("integration tests disabled (STRIKE_INTEGRATION=0)")
	}
	eng, err := container.New(cfg, endpoint.FullAlgorithmPolicy())
	if err != nil {
		t.Fatalf("container engine unreachable (%v); set STRIKE_INTEGRATION=0 to skip integration tests", err)
	}
	if pingErr := eng.Ping(t.Context()); pingErr != nil {
		t.Fatalf("container engine not responding (%v); set STRIKE_INTEGRATION=0 to skip integration tests", pingErr)
	}
	if infoErr := eng.Info(t.Context()); infoErr != nil {
		t.Fatalf("container engine info (%v); set STRIKE_INTEGRATION=0 to skip integration tests", infoErr)
	}
	return eng
}

// EngineClient returns an HTTP client to the engine's unix socket, for an
// integration test that needs an engine operation the Engine interface has no
// method for. The socket is the one CONTAINER_HOST names, read as strike reads
// the engine settings; a CONTAINER_HOST that names no unix socket fails the
// test.
func EngineClient(t *testing.T) *http.Client {
	t.Helper()
	cfg, _, err := engineConfig()
	if err != nil {
		t.Fatal(err)
	}
	sock, ok := strings.CutPrefix(cfg.Host, "unix://")
	if !ok {
		t.Fatal("CONTAINER_HOST names no unix socket; the test needs the engine's unix socket")
	}
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return transport.DialUnixSocket(ctx, sock)
		},
	}}
}

// engineConfig reports whether integration tests run and the engine settings
// they run with. STRIKE_INTEGRATION unset or 1 runs them and 0 skips them;
// every other value is an error, and so are engine settings strike would
// reject.
func engineConfig() (config.Engine, bool, error) {
	switch value, set := os.LookupEnv("STRIKE_INTEGRATION"); {
	case value == "0":
		return config.Engine{}, false, nil
	case set && value != "1":
		return config.Engine{}, false, errors.New("STRIKE_INTEGRATION is set and is neither 0 nor 1")
	}
	cfg, err := config.ParseEngine(os.Environ())
	if err != nil {
		return config.Engine{}, false, fmt.Errorf("container engine settings: %w", err)
	}
	return cfg, true, nil
}
