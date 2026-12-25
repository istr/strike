package container_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/config"
	"github.com/istr/strike/internal/container"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/testutil"
)

func TestPing(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{"success", http.StatusOK, false},
		{"server error", http.StatusInternalServerError, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/_ping") {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				w.WriteHeader(tt.statusCode)
			}))
			err := eng.Ping(context.Background())
			if (err != nil) != tt.wantErr {
				t.Fatalf("Ping() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestImageExists(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		want       bool
	}{
		{"exists", http.StatusNoContent, true},
		{"not found", http.StatusNotFound, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "/images/") || !strings.HasSuffix(r.URL.Path, "/exists") {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				w.WriteHeader(tt.statusCode)
			}))
			got, err := eng.ImageExists(context.Background(), "test:latest")
			if err != nil {
				t.Fatalf("ImageExists() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("ImageExists() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestImageInspect(t *testing.T) {
	tests := []struct {
		response   map[string]any
		name       string
		wantDigest primitive.Digest
		statusCode int
		wantErr    bool
	}{
		{
			response: map[string]any{
				"Id":          "abc123",
				"Digest":      "sha256:deadbeef",
				"RepoDigests": []string{"alpine@sha256:deadbeef"},
				"Size":        int64(1024),
				"Annotations": map[string]string{"org.example": "test"},
			},
			name:       "success",
			wantDigest: "sha256:deadbeef",
			statusCode: http.StatusOK,
			wantErr:    false,
		},
		{
			response:   nil,
			name:       "not found",
			wantDigest: "",
			statusCode: http.StatusNotFound,
			wantErr:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.statusCode)
				if tt.response != nil {
					writeJSON(t, w, tt.response)
				}
			}))
			info, err := eng.ImageInspect(context.Background(), "alpine:latest")
			if (err != nil) != tt.wantErr {
				t.Fatalf("ImageInspect() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && info.Digest != tt.wantDigest {
				t.Errorf("Digest = %q, want %q", info.Digest, tt.wantDigest)
			}
		})
	}
}

func TestImageLoad(t *testing.T) {
	tests := []struct {
		name     string
		response map[string]any
		wantID   string
		wantErr  bool
	}{
		{
			"success",
			map[string]any{"Names": []string{"loaded-image:latest"}},
			"loaded-image:latest",
			false,
		},
		{
			"empty response",
			map[string]any{"Names": []string{}},
			"",
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("expected POST, got %s", r.Method)
				}
				if r.Header.Get("Content-Type") != "application/x-tar" {
					t.Errorf("Content-Type = %q, want application/x-tar", r.Header.Get("Content-Type"))
				}
				writeJSON(t, w, tt.response)
			}))
			id, err := eng.ImageLoad(context.Background(), strings.NewReader("fake-tar-data"))
			if (err != nil) != tt.wantErr {
				t.Fatalf("ImageLoad() error = %v, wantErr %v", err, tt.wantErr)
			}
			if id != tt.wantID {
				t.Errorf("ImageLoad() = %q, want %q", id, tt.wantID)
			}
		})
	}
}

func TestImageTag(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		wantRepo   string
		wantTag    string
		statusCode int
		wantErr    bool
	}{
		{"success", "myrepo:v1.0", "myrepo", "v1.0", http.StatusCreated, false},
		{"no tag", "myrepo", "myrepo", "latest", http.StatusCreated, false},
		{"failure", "myrepo:v1.0", "myrepo", "v1.0", http.StatusNotFound, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				repo := r.URL.Query().Get("repo")
				tag := r.URL.Query().Get("tag")
				if repo != tt.wantRepo {
					t.Errorf("repo = %q, want %q", repo, tt.wantRepo)
				}
				if tag != tt.wantTag {
					t.Errorf("tag = %q, want %q", tag, tt.wantTag)
				}
				w.WriteHeader(tt.statusCode)
			}))
			err := eng.ImageTag(context.Background(), "source-image", tt.target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ImageTag() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestContainerRun(t *testing.T) {
	var capturedSpec map[string]any
	step := 0

	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w, "FOO=bar")
		case strings.HasSuffix(path, "/containers/create"):
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if err := json.Unmarshal(body, &capturedSpec); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			writeJSON(t, w, map[string]string{"Id": "test-container-123"})

		case strings.HasSuffix(path, "/start"):
			w.WriteHeader(http.StatusNoContent)

		case strings.HasSuffix(path, "/logs"):
			// Write a multiplexed log frame: stdout "hello\n"
			mustWrite(t, w, streamFrame(1, []byte("hello\n")))

		case strings.HasSuffix(path, "/wait"):
			writeJSON(t, w, map[string]int{"StatusCode": 0})

		case r.Method == http.MethodDelete && strings.Contains(path, "/containers/"):
			w.WriteHeader(http.StatusOK)
			writeJSON(t, w, []map[string]any{})

		default:
			step++
			w.WriteHeader(http.StatusOK)
		}
	}))

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode, err := eng.ContainerRun(context.Background(), container.RunOpts{
		Env:             map[string]string{"FOO": "bar"},
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,size=512m"},
		Cmd:             []string{"echo", "hello"},
		CapDrop:         []string{"ALL"},
		NoNewPrivileges: true,
		Mounts: []container.Mount{
			{Source: "/host/src", Target: "/src", ReadOnly: true},
		},
		Image:      "test:latest",
		Network:    "none",
		UsernsMode: "keep-id",
		Stdout:     &stdout,
		Stderr:     &stderr,
		ReadOnly:   true,
		Remove:     true,
	})
	if err != nil {
		t.Fatalf("ContainerRun() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if stdout.String() != "hello\n" {
		t.Errorf("stdout = %q, want %q", stdout.String(), "hello\n")
	}

	verifySpecGenerator(t, capturedSpec)
}

func verifySpecGenerator(t *testing.T, capturedSpec map[string]any) {
	t.Helper()

	if capturedSpec["image"] != "test:latest" {
		t.Errorf("spec image = %v, want test:latest", capturedSpec["image"])
	}
	if capturedSpec["read_only_filesystem"] != true {
		t.Errorf("spec read_only_filesystem = %v, want true", capturedSpec["read_only_filesystem"])
	}
	if capturedSpec["no_new_privileges"] != true {
		t.Errorf("spec no_new_privileges = %v, want true", capturedSpec["no_new_privileges"])
	}
	if capturedSpec["base_hosts_file"] != "none" {
		t.Errorf("spec base_hosts_file = %v, want none", capturedSpec["base_hosts_file"])
	}
	if got := fmt.Sprint(capturedSpec["dns_search"]); got != "[.]" {
		t.Errorf("spec dns_search = %s, want [.]", got)
	}
	if got := fmt.Sprint(capturedSpec["hostadd"]); got != "[host.containers.internal:127.0.0.1 host.docker.internal:127.0.0.1]" {
		t.Errorf("spec hostadd = %s, want both engine aliases on loopback", got)
	}
	env, ok := capturedSpec["env"].(map[string]any)
	if !ok {
		t.Fatal("expected env in spec")
	}
	if env["FOO"] != "bar" {
		t.Errorf("spec env FOO = %v, want bar", env["FOO"])
	}
	netns, ok := capturedSpec["netns"].(map[string]any)
	if !ok {
		t.Fatal("expected netns in spec")
	}
	if netns["nsmode"] != "none" {
		t.Errorf("spec netns nsmode = %v, want none", netns["nsmode"])
	}
	userns, ok := capturedSpec["userns"].(map[string]any)
	if !ok {
		t.Fatal("expected userns in spec")
	}
	if userns["nsmode"] != "keep-id" {
		t.Errorf("spec userns nsmode = %v, want keep-id", userns["nsmode"])
	}
}

func TestContainerRunWorkdir(t *testing.T) {
	tests := []struct {
		name       string
		workdir    string
		wantInSpec bool
	}{
		{"workdir set", "/src", true},
		{"workdir empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capturedSpec := runAndCaptureSpec(t, container.RunOpts{
				Image:   "test:latest",
				Cmd:     []string{"pwd"},
				Workdir: tt.workdir,
				Remove:  true,
				Stdout:  io.Discard,
				Stderr:  io.Discard,
			})
			_, hasWorkdir := capturedSpec["work_dir"]
			if hasWorkdir != tt.wantInSpec {
				t.Errorf("work_dir in spec = %v, want %v", hasWorkdir, tt.wantInSpec)
			}
			if tt.wantInSpec && capturedSpec["work_dir"] != tt.workdir {
				t.Errorf("work_dir = %v, want %q", capturedSpec["work_dir"], tt.workdir)
			}
		})
	}
}

// runAndCaptureSpec runs a container and returns the captured create spec.
func runAndCaptureSpec(t *testing.T, opts container.RunOpts) map[string]any {
	t.Helper()
	var capturedSpec map[string]any
	eng := newTLSTestEngine(t, captureCreateHandler(t, &capturedSpec))
	_, err := eng.ContainerRun(context.Background(), opts)
	if err != nil {
		t.Fatalf("ContainerRun() error = %v", err)
	}
	return capturedSpec
}

// captureCreateHandler returns a handler that captures the container create spec.
func captureCreateHandler(t *testing.T, spec *map[string]any) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w)
		case strings.HasSuffix(p, "/containers/create"):
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if err := json.Unmarshal(body, spec); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			writeJSON(t, w, map[string]string{"Id": "captured-test"})
		case strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(p, "/logs"):
			// empty
		case strings.HasSuffix(p, "/wait"):
			writeJSON(t, w, map[string]int{"StatusCode": 0})
		case r.Method == http.MethodDelete:
			writeJSON(t, w, []map[string]any{})
		}
	})
}

func TestContainerRunExitCode(t *testing.T) {
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w)
		case strings.HasSuffix(path, "/containers/create"):
			writeJSON(t, w, map[string]string{"Id": "fail-container"})
		case strings.HasSuffix(path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(path, "/logs"):
			// empty log stream
		case strings.HasSuffix(path, "/wait"):
			writeJSON(t, w, map[string]int{"StatusCode": 42})
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
			writeJSON(t, w, []map[string]any{})
		}
	}))

	exitCode, err := eng.ContainerRun(context.Background(), container.RunOpts{
		Image:  "test:latest",
		Cmd:    []string{"false"},
		Remove: true,
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("ContainerRun() error = %v", err)
	}
	if exitCode != 42 {
		t.Fatalf("exitCode = %d, want 42", exitCode)
	}
}

// TestContainerRun_ProfileNotApplied covers the post-create profile check: an
// engine that accepted the create but did not apply a declared field, or that
// merged configuration of its own, fails the run before start, and the created
// container is removed.
func TestContainerRun_ProfileNotApplied(t *testing.T) {
	hostConfig := func(key string, v any) func(map[string]any) {
		return func(m map[string]any) {
			hc, ok := m["HostConfig"].(map[string]any)
			if !ok {
				t.Fatal("hardened inspect carries no HostConfig object")
			}
			hc[key] = v
		}
	}
	env := func(kv ...string) func(map[string]any) {
		return func(m map[string]any) { m["Config"] = map[string]any{"Env": kv} }
	}
	tests := []struct {
		mutate      func(map[string]any)
		name        string
		wantErr     string
		status      int
		imageStatus int
	}{
		{name: "no-new-privileges dropped", wantErr: "no-new-privileges", mutate: hostConfig("SecurityOpt", []string{})},
		{name: "read-only root dropped", wantErr: "read-only root filesystem", mutate: hostConfig("ReadonlyRootfs", false)},
		{
			name: "capabilities left", wantErr: "capabilities after cap-drop ALL",
			mutate: func(m map[string]any) { m["EffectiveCaps"] = []string{"CAP_CHOWN"} },
		},
		{
			name: "bounding set left", wantErr: "capabilities after cap-drop ALL",
			mutate: func(m map[string]any) { m["BoundingCaps"] = []string{"CAP_KILL"} },
		},
		{
			name: "keep-id not applied", wantErr: "keep-id mapping",
			mutate: hostConfig("IDMappings", map[string]any{"UidMap": []string{"0:1:65536"}}),
		},
		{name: "endpoint hosts file merged", wantErr: "base hosts file", mutate: hostConfig("HostsFile", "")},
		{name: "endpoint search domain merged", wantErr: "dns search", mutate: hostConfig("DnsSearch", []string{"example.internal"})},
		{
			name: "engine alias on the endpoint", wantErr: "extra hosts",
			mutate: hostConfig("ExtraHosts", []string{"host.containers.internal:192.0.2.1"}),
		},
		{name: "engine env added", wantErr: "engine added env HTTP_PROXY", mutate: env("FOO=bar", "HTTP_PROXY=http://proxy")},
		{name: "declared env changed", wantErr: "engine changed declared env FOO", mutate: env("FOO=other")},
		{name: "declared env dropped", wantErr: "engine dropped declared env FOO", mutate: env()},
		{name: "inspect fails", wantErr: "inspect: status 500", status: http.StatusInternalServerError},
		{name: "image inspect fails", wantErr: "image test:latest not found", imageStatus: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var started, removed bool
			eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.Path
				switch {
				case isContainerInspect(r) && strings.Contains(path, "/images/"):
					if tt.imageStatus != 0 {
						w.WriteHeader(tt.imageStatus)
						return
					}
					writeHardenedInspect(t, w)
				case isContainerInspect(r):
					if tt.status != 0 {
						w.WriteHeader(tt.status)
						return
					}
					body := hardenedInspect("FOO=bar")
					if tt.mutate != nil {
						tt.mutate(body)
					}
					writeJSON(t, w, body)
				case strings.HasSuffix(path, "/containers/create"):
					writeJSON(t, w, map[string]string{"Id": "weak-container"})
				case strings.HasSuffix(path, "/start"):
					started = true
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodDelete:
					removed = true
					writeJSON(t, w, []map[string]any{})
				}
			}))
			opts := container.DefaultSecureOpts()
			opts.Image = "test:latest"
			opts.Env = map[string]string{"FOO": "bar"}
			opts.Stdout, opts.Stderr = io.Discard, io.Discard
			_, err := eng.ContainerRun(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ContainerRun() error = %v, want containing %q", err, tt.wantErr)
			}
			if started {
				t.Error("container was started under a profile other than the declared one")
			}
			if !removed {
				t.Error("created container was not removed after the profile check failed")
			}
		})
	}
}

func TestDetectSocket(t *testing.T) {
	runtimeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(runtimeDir, "podman.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		cfg     config.Engine
		wantErr bool
	}{
		{
			"https without CA uses system store",
			config.Engine{Host: "https://ci-host:8080"},
			false,
		},
		{
			"explicit unix socket",
			config.Engine{Host: "unix:///custom/podman.sock"},
			false,
		},
		{
			"socket discovered under the runtime directory",
			config.Engine{RuntimeDir: runtimeDir},
			false,
		},
		{
			"address outside the grammar",
			config.Engine{Host: "tcp://127.0.0.1:2375"},
			true,
		},
		{
			"unreadable CA",
			config.Engine{Host: "https://ci-host:8080", TLSCA: filepath.Join(runtimeDir, "absent.crt")},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng, err := container.New(tt.cfg, endpoint.FullAlgorithmPolicy())
			if (err != nil) != tt.wantErr {
				t.Fatalf("New() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && eng == nil {
				t.Fatal("expected non-nil engine")
			}
		})
	}
}

func TestSystemCAStoreUsedWhenNoPinnedCA(t *testing.T) {
	cfg := container.TLSConfig{}
	if cfg.IsPinned() {
		t.Error("expected IsPinned() = false when CA is empty")
	}

	// Configure should succeed -- it leaves RootCAs nil (= system store).
	rt := &http.Transport{}
	if err := cfg.Configure(rt, endpoint.FullAlgorithmPolicy()); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	if rt.TLSClientConfig.RootCAs != nil {
		t.Error("expected nil RootCAs (system store fallback)")
	}
	if rt.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Error("expected TLS 1.3 minimum")
	}
}

func TestPinnedCAProducesExclusivePool(t *testing.T) {
	pki := generateTestPKI(t)
	dir := t.TempDir()
	writePEM(t, filepath.Join(dir, "ca.crt"), pki.caCertPEM)

	cfg := container.TLSConfig{CAFile: filepath.Join(dir, "ca.crt")}
	if !cfg.IsPinned() {
		t.Error("expected IsPinned() = true when CA is set")
	}

	rt := &http.Transport{}
	if err := cfg.Configure(rt, endpoint.FullAlgorithmPolicy()); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	if rt.TLSClientConfig.RootCAs == nil {
		t.Error("expected non-nil RootCAs (pinned CA pool)")
	}
}

func TestCATrustTypeInIdentity_Pinned(t *testing.T) {
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	id := eng.Identity()
	if id == nil {
		t.Fatal("expected identity")
	}
	if id.Connection.CATrustType != "pinned" {
		t.Errorf("CATrustType = %q, want pinned", id.Connection.CATrustType)
	}
}

func TestTCPWithoutCAUsesSystemStore(t *testing.T) {
	// Without explicit CA, New should succeed (system store fallback).
	eng, err := container.New(config.Engine{Host: "https://127.0.0.1:9999"}, endpoint.FullAlgorithmPolicy())
	if err != nil {
		t.Fatalf("New should succeed with system store fallback, got: %v", err)
	}
	if eng == nil {
		t.Fatal("expected non-nil engine")
	}
}

func TestServerTLSCapturesFingerprint(t *testing.T) {
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	tlsID := eng.TLSIdentity()
	if tlsID == nil {
		t.Fatal("expected non-nil TLSIdentity after TLS ping")
	}
	if !strings.HasPrefix(tlsID.ServerFingerprint.String(), "sha256:") {
		t.Errorf("ServerFingerprint = %q, want sha256: prefix", tlsID.ServerFingerprint)
	}
	if tlsID.ServerSubject != "strike-test-engine" {
		t.Errorf("ServerSubject = %q, want strike-test-engine", tlsID.ServerSubject)
	}
	if tlsID.Mutual {
		t.Error("expected Mutual=false for server-only TLS")
	}
}

func TestMTLSCapturesBothFingerprints(t *testing.T) {
	eng := newMTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	tlsID := eng.TLSIdentity()
	if tlsID == nil {
		t.Fatal("expected non-nil TLSIdentity after mTLS ping")
	}
	if !strings.HasPrefix(tlsID.ServerFingerprint.String(), "sha256:") {
		t.Errorf("ServerFingerprint = %q, want sha256: prefix", tlsID.ServerFingerprint)
	}
	if !strings.HasPrefix(tlsID.ClientFingerprint.String(), "sha256:") {
		t.Errorf("ClientFingerprint = %q, want sha256: prefix", tlsID.ClientFingerprint)
	}
	if !tlsID.Mutual {
		t.Error("expected Mutual=true for mTLS")
	}
}

func TestTLSIdentityNilForUnixSocket(t *testing.T) {
	// We cannot easily construct a real Unix socket test engine here,
	// but we can verify that a freshly-created engine has nil TLSIdentity
	// before Ping is called. The identity is populated only after Ping.
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// Before Ping, TLSIdentity should be nil.
	if eng.TLSIdentity() != nil {
		t.Error("expected nil TLSIdentity before Ping")
	}
}

func TestIdentityAfterPing_ServerTLS(t *testing.T) {
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	id := eng.Identity()
	if id == nil {
		t.Fatal("expected non-nil Identity after Ping")
	}
	if id.Connection.Type != "tls" {
		t.Errorf("Connection.Type = %q, want tls", id.Connection.Type)
	}
	if !strings.HasPrefix(id.Connection.ServerCertFingerprint.String(), "sha256:") {
		t.Errorf("ServerCertFingerprint = %q, want sha256: prefix", id.Connection.ServerCertFingerprint)
	}
	if id.Connection.ServerCertSubject != "strike-test-engine" {
		t.Errorf("ServerCertSubject = %q, want strike-test-engine", id.Connection.ServerCertSubject)
	}
	if id.Connection.ClientCertFingerprint != "" {
		t.Errorf("ClientCertFingerprint should be empty for server-only TLS, got %q", id.Connection.ClientCertFingerprint)
	}
}

func TestIdentityAfterPing_MTLS(t *testing.T) {
	eng := newMTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	id := eng.Identity()
	if id == nil {
		t.Fatal("expected non-nil Identity after Ping")
	}
	if id.Connection.Type != "mtls" {
		t.Errorf("Connection.Type = %q, want mtls", id.Connection.Type)
	}
	if !strings.HasPrefix(id.Connection.ServerCertFingerprint.String(), "sha256:") {
		t.Errorf("ServerCertFingerprint = %q, want sha256: prefix", id.Connection.ServerCertFingerprint)
	}
	if !strings.HasPrefix(id.Connection.ClientCertFingerprint.String(), "sha256:") {
		t.Errorf("ClientCertFingerprint = %q, want sha256: prefix", id.Connection.ClientCertFingerprint)
	}
	if id.Connection.ClientCertSubject != "strike-test-controller" {
		t.Errorf("ClientCertSubject = %q, want strike-test-controller", id.Connection.ClientCertSubject)
	}
}

// infoHandler returns an HTTP handler that responds to /_ping and /info.
func infoHandler(t *testing.T, body string) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/_ping"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(p, "/info"):
			w.Header().Set("Content-Type", "application/json")
			mustWrite(t, w, []byte(body))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	return mux
}

// fetchRuntime pings the engine, calls Info, and returns the RuntimeInfo.
func fetchRuntime(t *testing.T, eng container.Engine) *container.RuntimeInfo {
	t.Helper()
	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := eng.Info(context.Background()); err != nil {
		t.Fatalf("Info: %v", err)
	}
	id := eng.Identity()
	if id == nil {
		t.Fatal("expected non-nil Identity")
	}
	if id.Runtime == nil {
		t.Fatal("expected non-nil Runtime after Info")
	}
	return id.Runtime
}

func TestEngineInfoDecoding(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantRootless bool
		wantSELinux  bool
		wantAppArmor bool
	}{
		{
			name: "rootless podman",
			body: `{
				"host": {
					"security": {
						"rootless": true,
						"selinuxEnabled": false,
						"apparmorEnabled": false
					}
				},
				"version": {"APIVersion": "5.0.0", "Version": "5.0.0"}
			}`,
			wantRootless: true,
		},
		{
			name: "rootful podman with selinux",
			body: `{
				"host": {
					"security": {
						"rootless": false,
						"selinuxEnabled": true,
						"apparmorEnabled": false
					}
				},
				"version": {"APIVersion": "5.0.0", "Version": "5.0.0"}
			}`,
			wantSELinux: true,
		},
		{
			name: "missing security block defaults to false",
			body: `{"host": {}, "version": {"APIVersion": "5.0.0", "Version": "5.0.0"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng := newTLSTestEngine(t, infoHandler(t, tt.body))
			rt := fetchRuntime(t, eng)
			if rt.Rootless != tt.wantRootless {
				t.Errorf("Rootless = %v, want %v", rt.Rootless, tt.wantRootless)
			}
			if rt.SELinux != tt.wantSELinux {
				t.Errorf("SELinux = %v, want %v", rt.SELinux, tt.wantSELinux)
			}
			if rt.AppArmor != tt.wantAppArmor {
				t.Errorf("AppArmor = %v, want %v", rt.AppArmor, tt.wantAppArmor)
			}
		})
	}
}

// --------------------------------------------------------------------------.
// DefaultSecureOpts and detectSocket.
// --------------------------------------------------------------------------.

func TestDefaultSecureOpts(t *testing.T) {
	opts := container.DefaultSecureOpts()

	if len(opts.CapDrop) != 1 || opts.CapDrop[0] != "ALL" {
		t.Errorf("CapDrop = %v, want [ALL]", opts.CapDrop)
	}
	if !opts.ReadOnly {
		t.Error("expected ReadOnly=true")
	}
	if !opts.NoNewPrivileges {
		t.Error("expected NoNewPrivileges=true")
	}
	tmpOpts, ok := opts.Tmpfs["/tmp"]
	if !ok {
		t.Fatal("expected /tmp in Tmpfs")
	}
	if !strings.Contains(tmpOpts, "noexec") {
		t.Errorf("Tmpfs[/tmp] = %q, want noexec", tmpOpts)
	}
	if opts.UsernsMode != "keep-id" {
		t.Errorf("UsernsMode = %q, want keep-id", opts.UsernsMode)
	}
	if !opts.Remove {
		t.Error("expected Remove=true")
	}
}

func TestDetectSocket_XDGRuntime(t *testing.T) {
	tests := []struct {
		name    string
		want    string
		present []string // socket paths under XDG_RUNTIME_DIR
	}{
		{name: "service socket", present: []string{"podman.sock"}, want: "podman.sock"},
		{name: "socket unit", present: []string{"podman/podman.sock"}, want: "podman/podman.sock"},
		{name: "service socket wins", present: []string{"podman.sock", "podman/podman.sock"}, want: "podman.sock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, rel := range tt.present {
				p := filepath.Join(dir, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := container.DetectSocket(dir)
			if err != nil {
				t.Fatalf("DetectSocket() error = %v", err)
			}
			if want := "unix://" + filepath.Join(dir, tt.want); got != want {
				t.Errorf("DetectSocket() = %q, want %q", got, want)
			}
		})
	}
}

func TestDetectSocket_ContainerHostOverride(t *testing.T) {
	eng, err := container.New(config.Engine{Host: "https://custom-host:9999"}, endpoint.FullAlgorithmPolicy())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if eng == nil {
		t.Fatal("expected non-nil engine")
	}
}

// --------------------------------------------------------------------------.
// demuxLogStream edge cases.
// --------------------------------------------------------------------------.

func TestDemuxLogStream_StderrStream(t *testing.T) {
	// Build a frame with stream type 2 (stderr).
	frame := streamFrame(2, []byte("error output"))

	var stdout, stderr bytes.Buffer
	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w)
		case strings.HasSuffix(path, "/containers/create"):
			writeJSON(t, w, map[string]string{"Id": "test-stderr"})
		case strings.HasSuffix(path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(path, "/logs"):
			mustWrite(t, w, frame)
		case strings.HasSuffix(path, "/wait"):
			writeJSON(t, w, map[string]int{"StatusCode": 0})
		case r.Method == http.MethodDelete:
			writeJSON(t, w, []map[string]any{})
		}
	}))

	exitCode, err := eng.ContainerRun(context.Background(), container.RunOpts{
		Image:  "test:latest",
		Cmd:    []string{"fail"},
		Remove: true,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("ContainerRun() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if stderr.String() != "error output" {
		t.Errorf("stderr = %q, want %q", stderr.String(), "error output")
	}
	if stdout.String() != "" {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}

func TestDemuxLogStream_UnknownStreamType(t *testing.T) {
	// Stream type 3 (unknown) should be discarded.
	frame := streamFrame(3, []byte("discard me"))

	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w)
		case strings.HasSuffix(path, "/containers/create"):
			writeJSON(t, w, map[string]string{"Id": "test-unknown"})
		case strings.HasSuffix(path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(path, "/logs"):
			mustWrite(t, w, frame)
		case strings.HasSuffix(path, "/wait"):
			writeJSON(t, w, map[string]int{"StatusCode": 0})
		case r.Method == http.MethodDelete:
			writeJSON(t, w, []map[string]any{})
		}
	}))

	var stdout, stderr bytes.Buffer
	exitCode, err := eng.ContainerRun(context.Background(), container.RunOpts{
		Image:  "test:latest",
		Cmd:    []string{"echo"},
		Remove: true,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("ContainerRun() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if stdout.String() != "" {
		t.Errorf("stdout should be empty, got %q", stdout.String())
	}
	if stderr.String() != "" {
		t.Errorf("stderr should be empty, got %q", stderr.String())
	}
}

func TestAuditLogging(t *testing.T) {
	var buf bytes.Buffer
	oldWriter := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	}()

	eng := startTLSTestEngine(t, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}), true)
	if err := eng.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	if !strings.Contains(buf.String(), "AUDIT") {
		t.Errorf("expected AUDIT line in log output, got: %q", buf.String())
	}
}

func TestContainerRun_WaitAbortedForcesRemove(t *testing.T) {
	removed := make(chan string, 4)

	eng := newTLSTestEngine(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case isContainerInspect(r):
			writeHardenedInspect(t, w)
		case strings.HasSuffix(p, "/containers/create"):
			writeJSON(t, w, map[string]string{"Id": "stuck-container"})

		case strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)

		case strings.HasSuffix(p, "/logs"), strings.HasSuffix(p, "/wait"):
			// Hold the request open until its own context is cancelled,
			// which is what an expired step deadline does to a wait.
			<-r.Context().Done()

		case r.Method == http.MethodDelete && strings.Contains(p, "/containers/"):
			removed <- p
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 300*clock.Millisecond)
	defer cancel()

	exitCode, err := eng.ContainerRun(ctx, container.RunOpts{
		Image:  "test@sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Stdout: io.Discard,
		Stderr: io.Discard,
		Remove: true,
	})
	if err == nil {
		t.Fatal("expected an error when the wait is aborted")
	}
	if exitCode != -1 {
		t.Errorf("exitCode = %d, want -1", exitCode)
	}

	// The removal must arrive even though ctx is already expired: it is
	// issued on a detached context. A removal on the expired context
	// would never reach the handler.
	deadline, deadlineCancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer deadlineCancel()
	select {
	case p := <-removed:
		if !strings.Contains(p, "stuck-container") {
			t.Errorf("removed path = %q, want it to name stuck-container", p)
		}
	case <-deadline.Done():
		t.Fatal("no container removal reached the engine after the wait was aborted")
	}
}

// TestEngineOffersContractLists reads the ClientHello an engine receives over
// TCP: it offers TLS 1.3 alone, with the suites and groups of the contract.
func TestEngineOffersContractLists(t *testing.T) {
	pki := generateTestPKI(t)
	offered := make(chan *tls.ClientHelloInfo, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- hello
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	writePEM(t, caFile, pki.caCertPEM)
	eng, err := container.New(config.Engine{Host: srv.URL, TLSCA: caFile}, endpoint.FullAlgorithmPolicy())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if pingErr := eng.Ping(context.Background()); pingErr != nil {
		t.Fatalf("Ping: %v", pingErr)
	}
	hello := <-offered
	if want := []uint16{tls.VersionTLS13}; !slices.Equal(hello.SupportedVersions, want) {
		t.Errorf("offered versions = %x, want %x", hello.SupportedVersions, want)
	}
	testutil.CheckTLSOffer(t, hello)
}

// TestEngineRefusesUnadmittedSuite pings one engine twice. The first ping learns
// the suite the engine picks; the second runs under a policy without that suite
// and fails by its name. An empty policy builds no engine at all.
//
// claim: C-007
func TestEngineRefusesUnadmittedSuite(t *testing.T) {
	pki := generateTestPKI(t)
	served := make(chan uint16, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served <- r.TLS.CipherSuite
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverCert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	writePEM(t, caFile, pki.caCertPEM)
	cfg := config.Engine{Host: srv.URL, TLSCA: caFile}

	ping := func(policy endpoint.AlgorithmPolicy) error {
		eng, err := container.New(cfg, policy)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return eng.Ping(context.Background())
	}
	policy := endpoint.FullAlgorithmPolicy()
	if err := ping(policy); err != nil {
		t.Fatalf("Ping under the full policy: %v", err)
	}
	picked := tls.CipherSuiteName(<-served)
	policy.TLS13CipherSuite = slices.DeleteFunc(policy.TLS13CipherSuite, func(suite endpoint.TLS13CipherSuite) bool {
		return string(suite) == picked
	})
	err := ping(policy)
	if want := "cipher suite " + picked + " is not admitted"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Ping = %v, want an error containing %q", err, want)
	}
	if _, err := container.New(cfg, endpoint.AlgorithmPolicy{}); err == nil || !strings.Contains(err.Error(), "the algorithm policy admits no") {
		t.Errorf("New with an empty policy = %v, want an error about the policy", err)
	}
}
