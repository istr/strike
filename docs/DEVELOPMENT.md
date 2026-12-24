# Development Guidelines

This document defines the code security, quality, and style standards for
strike. It serves as the authoritative reference for code reviews, CI
enforcement, and contributor onboarding.

## 1. Security

strike is a CI/CD executor that handles signing keys, secrets, and arbitrary
container images. Security is not a feature -- it is a constraint that shapes
every design decision.

### 1.1 Command injection prevention

strike has zero `exec.Command` calls and zero `os/exec` imports. All
external operations -- container execution, state capture, kubectl, HTTP
probes -- use the `container.Engine` REST API over a Unix socket
(`internal/container/`). This eliminates command injection and subprocess
spawning as attack vectors entirely.

**Rule: never use `os/exec`.** No `exec.Command`, no `exec.CommandContext`,
no subprocess spawning of any kind, anywhere in the codebase.

```go
// Correct: use the container.Engine interface
exitCode, err := engine.ContainerRun(ctx, container.RunOpts{
    Image: imageRef,
    Cmd:   []string{"build", "-o", "/out/bin"},
})

// Prohibited: any use of os/exec
exec.Command("podman", "run", imageRef)          // NEVER
exec.CommandContext(ctx, "curl", url)             // NEVER
exec.Command("sh", "-c", "podman push "+imageRef) // NEVER
```

gosec rule G204 and golangci-lint enforce this. The architecture eliminates
G204 findings by design -- there are no `//nolint:gosec` directives for G204.

### 1.2 Path traversal prevention

strike processes tar archives (OCI image layers, cache artifacts) and mounts
host paths into containers. Path traversal is the second-highest risk.

**Rule: `filepath.Clean` is not a security control.** It computes the shortest
equivalent path but does not prevent escaping a directory boundary.
`filepath.Join("/safe/", filepath.Clean("../../etc/passwd"))` yields
`/etc/passwd`.

**Use `filepath.IsLocal` (Go 1.20+) for untrusted paths:**

```go
func safePath(base, untrusted string) (string, error) {
    if !filepath.IsLocal(untrusted) {
        return "", fmt.Errorf("path traversal: %q", untrusted)
    }
    full := filepath.Join(base, untrusted)
    // Double-check: resolved path must be under base
    if !strings.HasPrefix(full, filepath.Clean(base)+string(os.PathSeparator)) {
        return "", fmt.Errorf("path escape: %q resolves outside %q", untrusted, base)
    }
    return full, nil
}
```

**Tar extraction must validate every entry:**

```go
for {
    header, err := tr.Next()
    if err == io.EOF { break }
    if err != nil { return err }

    // Reject path traversal
    if !filepath.IsLocal(header.Name) {
        return fmt.Errorf("path traversal in tar: %q", header.Name)
    }

    // Reject symlinks pointing outside
    if header.Typeflag == tar.TypeSymlink {
        if !filepath.IsLocal(header.Linkname) {
            return fmt.Errorf("symlink traversal in tar: %q -> %q", header.Name, header.Linkname)
        }
    }

    // Reject device nodes, FIFOs, etc.
    switch header.Typeflag {
    case tar.TypeReg, tar.TypeDir, tar.TypeSymlink:
        // allowed
    default:
        return fmt.Errorf("disallowed tar entry type %d: %q", header.Typeflag, header.Name)
    }

    // Enforce size limit (prevent decompression bombs)
    if header.Size > maxFileSize {
        return fmt.Errorf("tar entry %q exceeds size limit: %d > %d", header.Name, header.Size, maxFileSize)
    }
}
```

### 1.3 Secret handling

Secrets flow: lane definition (source URI) -> strike process memory ->
container environment variable. At no point may a secret value:

- Appear in process arguments (visible in `ps aux`).
- Be included in log output or error messages.
- Be written to disk (cache artifacts, temporary files).
- Be included in OCI image layers or annotations.

The current implementation passes secrets via `os.Setenv` combined with
`--env NAME` (name only, no value in args). Future work: wrap secret values
in a `SecretString` type with `String() string` returning `[REDACTED]`.

### 1.4 Cryptography

- Random numbers: `crypto/rand` only. `math/rand` is prohibited for any
  purpose (gosec G404).
- Hashing: SHA-256 (`crypto/sha256`). MD5 and SHA-1 are prohibited (gosec
  G401).
- Signing: ECDSA P-256 via `crypto/ecdsa`. The signature format is raw
  `r||s` (32 bytes each, zero-padded), base64-encoded.
- Key encryption: scrypt KDF with NaCl secretbox (cosign-compatible format).
- TLS: every configuration starts from `transport.TLSConfig`, which takes the
  suites and groups of an `endpoint.AlgorithmPolicy` (ADR-062 D2) and checks
  what each handshake negotiated. Do not set `InsecureSkipVerify: true`
  (gosec G402).
- Constant-time comparison: use `crypto/subtle.ConstantTimeCompare` for
  comparing MACs, signatures, or other security-critical byte slices.

### 1.5 Error message security

Error messages at package boundaries (where they may reach the user) must not
contain host paths, secret values, internal hostnames, or stack traces:

```go
// Internal error (for logging, debugging)
fmt.Errorf("registry auth to %s with token %s: %w", registryURL, token, err) // WRONG

// Safe error (crosses package boundary)
fmt.Errorf("registry authentication failed: %w", err) // CORRECT
```

### 1.6 Security toolchain

Run in CI on every change:

| Tool | Purpose | Config |
|------|---------|--------|
| golangci-lint (gosec) | Pattern-based security scanning | `.golangci.yml` |
| govulncheck | Reachable vulnerability detection | `govulncheck ./...` |
| go test -race | Data race detection | Always enabled in CI |

The dev container carries these tools as part of a fixed tool set, listed in
docs/DEVELOPMENT-ENDPOINT-PREMISES.md, section "The dev container"; a tool
missing from it is added by a reviewed change to the Containerfile.

gosec rules to watch for:
- G101: Hardcoded credentials
- G107: SSRF via variable URL
- G110: Decompression bomb (`io.Copy` without limit)
- G204: Subprocess with variable command (eliminated by design -- zero `os/exec` usage)
- G304: File path from variable (path traversal)
- G401: Weak hash (MD5, SHA-1)
- G402: TLS InsecureSkipVerify
- G404: `math/rand` for security

## 2. Testing

### 2.1 Test structure

All tests use the table-driven pattern with named subtests:

```go
func TestOutputRef_Ref(t *testing.T) {
    tests := []struct {
        name string
        ref  lane.OutputRef
        want string
    }{
        {"simple", lane.OutputRef{Step: "build", Output: "binary"}, "build.binary"},
        {"hyphens", lane.OutputRef{Step: "npm-install", Output: "node-modules"}, "npm-install.node-modules"},
        {"numeric", lane.OutputRef{Step: "s1", Output: "a"}, "s1.a"},
    }
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            if got := tt.ref.Ref(); got != tt.want {
                t.Errorf("Ref() = %q, want %q", got, tt.want)
            }
        })
    }
}
```

Rules:
- Every `t.Run` subtest must contain at least one assertion.
- Test both success and error paths.
- Test edge cases: empty input, nil pointers, zero values, maximum values.
- Use `t.Fatalf` for precondition failures, `t.Errorf` for assertion failures
  (allows remaining assertions to run).

### 2.2 Testing external commands

Unit tests must not require podman, kubectl, or any external binary.

**Approach: httptest mock servers**

Container operations are tested against `httptest` mock servers that simulate
the podman libpod REST API. The engine address grammar admits only `unix://`
and `https://`, so a mock engine is an httptest server started with TLS whose
`srv.URL` is passed straight to `container.New` as the `Host` of a
`config.Engine`; there is no plaintext fallback. The ephemeral-PKI helpers `newTLSTestEngine` and
`newMTLSTestEngine` in `internal/container/testpki_test.go` are the pattern to
copy.

Since strike has zero `os/exec` usage, there is no need for
`TestHelperProcess` patterns or subprocess mocking.

### 2.3 File system testing

- Use `t.TempDir()` for tests that write files. It is automatically cleaned
  up after the test.
- Use `testing/fstest.MapFS` for tests that only read files (in-memory, no
  disk I/O).
- For crypto tests, generate deterministic test keys in `TestMain` or test
  setup, not at package init time.

### 2.4 Coverage

Target: 100% statement coverage for all non-generated code. Measure with:

```sh
go test -coverprofile=coverage.out -covermode=atomic ./...
go tool cover -func=coverage.out
```

Exclude from coverage measurement:
- The generated CUE type files `internal/*/*.gen.go` (produced by `make
  generate`, gitignored): `internal/lane/lane.gen.go`,
  `internal/primitive/primitive.gen.go`, `internal/endpoint/endpoint.gen.go`,
  `internal/output/output.gen.go`, `internal/provenance/provenance.gen.go`,
  `internal/record/record.gen.go`, `internal/deploy/attest.gen.go`.

Focus coverage investment on:
- All error return paths (what happens when podman fails, when the registry is
  unreachable, when a secret is missing)
- Security-sensitive code (path validation, digest verification, signing)
- Edge cases (empty inputs, malformed image refs, concurrent access to State)

### 2.5 Integration tests

Integration tests that require external dependencies (podman, a registry)
run by default and acquire the engine through `testutil.RequireEngine(t)`.
The engine is a prerequisite: if it is unreachable, the test fails fast with a
hint to the opt-out rather than skipping silently. Set `STRIKE_INTEGRATION=0`
to opt out; unset or `1` runs the integration tests, and every other value
fails them. The engine settings are read from the environment as strike reads
them. Do not write per-package engine helpers; call `RequireEngine`:

```go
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
    return eng
}
```

A plain `go test ./...` runs the integration tests; without an engine they
fail fast with the opt-out hint, and `STRIKE_INTEGRATION=0 go test ./...`
skips them. Go may answer a plain run from its test cache, which does not see
the state of the engine or the harness; `make test`, and with it `make check`,
passes `-count=1`, so every test runs.

Five of them additionally need the local sigstore harness under
`test/sigstore-local`: the live keyless test in `internal/deploy`, the
registry-deploy test in `cmd/strike`, the two DoT tests in
`internal/transport`, and the mediated-peer test in `internal/mediator`. Each
calls `testutil.RequireHarness(t, engine, harnessDir)`, which restarts harness
containers that exist but are stopped, waits for the issuer, the transparency
log and the CT log to answer, and re-exports the timestamp authority's
certificate chain. That last step is not optional: the authority signs with an
in-memory key and mints a fresh certificate on every start, so a chain
exported before a restart no longer verifies what is produced after it.

Recovery is not creation. The harness is created by an operator with
`make -C test/sigstore-local up`, and a container set whose image digests no
longer match `compose.yaml` is reported rather than started -- starting it
would run an image the declaration no longer names. A cold start is therefore
needed on a fresh clone, after `down` or `clean`, after a container has been
removed by hand, and after any structural edit to `compose.yaml`.

Bind-mount contents divide into two cases that behave differently. The four
directory mounts, all of them `pki/`, are picked up live. The eight single-file
mounts -- the two CoreDNS configs, the Caddyfile, the Fulcio and zot configs,
the Keycloak realm export, and the exported Caddy root, mounted once for Fulcio
and once for zot -- bind the inode rather than the directory entry. A write
that replaces the file instead of truncating it in place is therefore invisible
to the running container for as long as it keeps running, with no log line
anywhere, because the service sees an unchanged file rather than a failed
reload. Most editing tools and `git checkout` replace the file, so this is the
common case and not an exotic one. Stop and start the container to re-bind the
mount to the current file.

### 2.6 Fuzz testing

Add fuzz tests for all input parsers and validators:
- `lane.Parse` (YAML/CUE validation)
- `registry.SpecHash` (cache key computation)

Fuzz tests must not panic on any input. Failing inputs are saved to
`testdata/fuzz/` and run as regression tests automatically.

### 2.7 Test lanes

A lane a test builds in Go -- a `lane.Lane` or `lane.Step` literal handed to
code that runs after `lane.Parse` -- is a lane `lane.Parse` would accept:
digest-pinned references, every field the schema requires, one step kind per
step, and every constraint the schema states. Code after Parse relies on the
schema and keeps no guard for a shape the schema rejects. A test that feeds
it such a shape exercises a state production cannot reach, and a guard added
to make that test pass is dead code. Example: the schema admits the image
output on a pack step only, so the registry deploy validator does not check
that the pushed image is a pack step.

The one exception is a test of the validation logic itself: `lane.Parse`,
`lane.ValidateLane` and its checks, the DAG construction checks (duplicate
step ids, cycles, the deploy-leaf rule), and the digest guards. Such a test
builds a lane the schema rejects, as input to the check under test. The
check still relies on the schema for every property it does not check
itself.

## 3. Code style

See `docs/CODE-STYLE.md` for lint-suppression policy, the allowed-annotations
table, and the chokepoint pattern for `//nolint` directives.

### 3.1 Formatting

- `gofmt` is the baseline. Prefer `gofumpt` for stricter formatting.
- `goimports` for import organization (stdlib, blank line, external).
- No manual import grouping beyond the standard two groups.

### 3.2 Naming conventions

**Packages:** Short, lowercase, singular nouns. The package name is the import
context for all its identifiers. Avoid stutter: `registry.Client` not
`registry.RegistryClient`.

Never create packages named `util`, `common`, `helper`, `models`, `types`, or
`interfaces`. These group by kind rather than responsibility.

**Variables and parameters:**
- Short names for short scopes: `i`, `err`, `ctx`, `buf`, `f`, `h`.
- Longer names for larger scopes: `imageDigest`, `signatureVerifier`.
- Loop variables: `i` for index, `name` or descriptive noun for range value.

**Receivers:** One or two letters, consistent within a type. `s` for `State`,
`c` for `Client`, `d` for `Deployer`, `r` for `Run`.

**Acronyms:** All-caps regardless of position: `URL`, `HTTP`, `ID`, `SBOM`,
`OCI`, `TLS`, `DAG`, `ECDSA`, `YAML`, `JSON`, `CUE`.

**Errors:**
- Sentinel: `var ErrNotFound = errors.New("not found")` -- prefix with `Err`.
- Types: `type BuildError struct { ... }` -- suffix with `Error`.

**Constructors:** `New()` when a package exports a single main type.
`NewClient()`, `NewState()` when multiple constructors exist.

### 3.3 Error handling

```go
// Wrap with context at each call site
if err := registry.Pull(tag); err != nil {
    return fmt.Errorf("step %q: pull cache artifact: %w", stepName, err)
}

// Check error identity
if errors.Is(err, ErrNotFound) {
    // handle not-found case
}

// Check error type
var buildErr *BuildError
if errors.As(err, &buildErr) {
    // access buildErr.Step, buildErr.ExitCode, etc.
}

// Handle errors once: return OR log, never both
```

Error strings: lowercase, no trailing punctuation, no "failed to" prefix.
The caller adds context. Chain reads naturally: `step "build": pull cache
artifact: connection refused`.

### 3.4 Interface design

Define interfaces at the consumer side, not the producer side. Keep them
small -- one or two methods. Extract interfaces only when you have a material
need (testing, multiple implementations, decoupling packages):

```go
// In deploy/ -- defines only what deploy needs from the signer
type ImageSigner interface {
    Sign(ctx context.Context, digest string) error
}

// In deploy/ -- constructor accepts the interface
func NewDeployer(signer ImageSigner) *Deployer { ... }
```

Do not export interfaces before the need is proven. Do not create interfaces
that mirror a single concrete type's full method set.

### 3.5 Function design

- Single responsibility. If a function does two things, split it.
- Maximum 80 lines, 50 statements (enforced by golangci-lint `funlen`).
- Use guard clauses and early returns to reduce nesting.
- Maximum nesting depth: 4 levels (enforced by `nestif`).

```go
// Prefer early return (guard clause)
func process(input string) error {
    if input == "" {
        return fmt.Errorf("empty input")
    }
    if !isValid(input) {
        return fmt.Errorf("invalid input: %q", input)
    }
    // main logic at minimal indentation
    return doWork(input)
}
```

### 3.6 Documentation

Every exported name has a doc comment. The first sentence is a complete
sentence starting with the element name:

```go
// State tracks artifacts and step results across lane execution.
// All artifact references use "step_name.output_name" keys.
type State struct { ... }

// Register adds an artifact to the state under "step_name.output_name".
func (s *State) Register(stepName, outputName string, a Artifact) error { ... }

// ErrNotFound is returned when an artifact reference cannot be resolved.
var ErrNotFound = errors.New("not found")
```

Package-level doc goes in the package clause comment or a `doc.go` file.

### 3.7 Context propagation

- `context.Context` is always the first parameter, named `ctx`.
- Never store context in a struct.
- Use `context.WithTimeout` for operations that may hang.
- Use `signal.NotifyContext` at the CLI entry point for graceful shutdown.

### 3.8 Concurrency

Execution is completely lock-free (ADR-052): production code -- `cmd/`
and `internal/`, excluding `*_test.go` and `*.gen.go` -- declares no
mutual-exclusion primitive. `sync.Mutex`, `sync.RWMutex`, `sync.Map`,
`sync.Cond`, and `sync.Once` (including `OnceFunc`, `OnceValue`,
`OnceValues`) are banned. Shared state is coordinated only by:

- Single ownership: exactly one goroutine writes a value; readers
  obtain it after a join or a publication.
- Write-once publication through `sync/atomic`: the DAG walk publishes
  one record per step via `atomic.Pointer`; first-wins captures
  publish by compare-and-swap.
- Ownership transfer through channels: a collection has one owning
  collector goroutine, fed by producers its serve group joins.
- Completion joins through `sync.WaitGroup` or
  `golang.org/x/sync/errgroup`: a join waits only on work its owner
  spawned, and every blocking call a worker makes is bound to its
  context so that cancellation is an unblocking event.

Run `go test -race ./...` in CI -- always, no exceptions. In the dev
container `make test` runs it in the race image, because the dev container
carries no C compiler (docs/DEVELOPMENT-ENDPOINT-PREMISES.md). `-race` is
necessary but is not the certificate: the structural gate is zero
banned declarations (ADR-052 D7). Do not use `init()` functions.

## 4. golangci-lint configuration

The project uses a strict `.golangci.yml`. Key settings:

- `errcheck`: check type assertions and blank identifiers.
- `govet`: all analyzers enabled.
- `gosec`: no excluded rules -- all security checks active.
- `gocyclo`: max complexity 15.
- `funlen`: max 80 lines, 50 statements.
- `nestif`: max complexity 5.
- `testpackage`: enforces `_test` package suffix for black-box testing.
- `errorlint`: enforces `%w` wrapping and `errors.Is`/`errors.As`.
- `nolintlint`: requires justification for every `//nolint` directive.

Test files are exempted from `funlen`, `gocyclo`, and `gocognit` because
table-driven tests are naturally longer.

## 5. Dependency policy

Direct dependencies:

| Module | Purpose |
|--------|---------|
| `cuelang.org/go` | CUE schema validation |
| `github.com/CycloneDX/cyclonedx-go` | CycloneDX SBOM generation |
| `github.com/google/go-containerregistry` | OCI image manipulation |
| `github.com/package-url/packageurl-go` | PURL construction for SBOM components |
| `go.yaml.in/yaml/v3` | YAML parsing |
| `golang.org/x/crypto` | scrypt KDF, NaCl secretbox |
| `golang.org/x/net` | HTTP/2, network utilities |
| `golang.org/x/sync` | Concurrency primitives |

Adding a dependency requires:
1. Justification that copying is not feasible.
2. `govulncheck` clean report for the new dependency.
3. License compatibility check (MIT, BSD, Apache 2.0 only).
4. Transitive dependency count impact assessment.

Run `go mod verify` in CI to ensure dependency integrity. Commit `go.sum`.

### 5.1 Upgrading the toolchain, the modules and the image pins

One command moves the module to a Go release together with everything the
tree pins beside the toolchain:

```sh
go tool upgrade -n 1.27.4   # print what would change
go tool upgrade 1.27.4      # change it
```

It starts no process and no shell. The registries and release sources are
read over HTTPS, and the `go` commands run through the engine API in a
container from the Go image.

1. Every `cgr.dev/chainguard` image reference in a Containerfile, a Makefile,
   a Go file or a CUE file moves to the image its repository's tag names now.
   Each reference keeps its form: an index digest stays an index digest, and a
   manifest digest becomes the linux/amd64 manifest of the new index. A digest
   does not record its tag, so the `tags` table in `tools/upgrade` names every
   repository that follows another tag than `latest`. A digest the registry
   does not know is a test fixture and stays as written, and so does every
   reference in a file the `pinnedByHand` table names: a fixture that must
   stay an image no other pin names. Markdown is never rewritten: it records
   what was pinned when.
2. Every path a Containerfile copies out of a moved image is checked against
   the layers of the new image; a missing path is a finding. Every dynamically
   linked executable such a copy carries is printed with each library it needs
   that no `COPY` of the same Containerfile copies under that name. The command
   does not check which stage copies a library, nor what an executable loads
   at run time; check both after the rebuild.
3. Every Go tool those files pin as `<package>@<version>` -- the gate tools in
   `.devcontainer/Containerfile` and `Makefile` -- moves to the latest release
   of its module on the Go module proxy.
4. Every download a Containerfile pins with `ADD --checksum` moves to the
   latest release of its source, under the checksum the source publishes: an
   npm tarball once its sha512 matches the integrity the registry states, a
   GitHub release asset under the sha256 GitHub states for it. The
   `heldReleases` table keeps the podman client at its release: it follows
   the version of the engine (ADR-055) and moves with it. It also keeps
   Mistral Vibe at its release: a release marked latest may publish no
   vibe-acp build, so the operator moves that pin.
5. `go get -u -t go@<release> ./... tool` and `go mod tidy` run in the new Go
   image with the tree mounted, and move the `go` directive and every module
   requirement.

The command fails before it changes anything when the Go image does not carry
the requested release -- the free `cgr.dev` tier has no version tags, so a
release exists for this tree once the image under `latest` carries it, and a
patch release of an older line never does once `latest` has moved past that
line -- when a download does not match what its source publishes, and when a
finding remains. Settle a finding in the Containerfile and run the command
again; the check reads the new image, not the pinned one.

Afterwards the dev container still carries the old toolchain and refuses the
module. Rebuild the dev container, then run `make check`; what a moved
dependency or gate tool breaks is fixed there.

The command does not move the harness images in
`test/sigstore-local/compose.yaml`. A harness refresh re-mints the harness
trust material and the goldens that record it, and is a procedure of its own.

## 6. Commit messages

This project uses [Conventional Commits](https://www.conventionalcommits.org)
backed by [git-cliff](https://git-cliff.org) for changelog generation (see
`cliff.toml`).

Format: `<type>(<optional scope>): <description>`

- Imperative mood, max 72 characters, no period.
- Type is mandatory. Allowed types (matching `cliff.toml` commit parsers):
  `feat`, `fix`, `refactor`, `perf`, `test`, `doc`, `style`, `chore`, `ci`,
  `revert`.
- Scope is optional but encouraged when the change is clearly scoped to a
  single package or area (e.g., `fix(container): ...`, `feat(lane): ...`,
  `test(deploy): ...`).
- Breaking changes: add `!` after the type/scope (e.g., `feat!: ...` or
  `fix(lane)!: ...`) and explain in the commit body.
- Reference issue numbers where applicable.
- A commit produced with an AI model MUST end with one `Co-Authored-By:`
  trailer per model, naming the model
  (`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`), and MUST NOT
  disclose any other detail of the AI interaction: no session links or ids
  (e.g. a `Claude-Session:` trailer), no prompts, transcripts, or tool
  metadata.
- Every commit is GPG-signed: the operator's global git configuration sets
  `commit.gpgsign`, and the key lives on the host, reached from the
  devcontainer through the forwarded gpg-agent socket. A commit from an
  agent shell fails with `gpg: signing failed: Timeout` while the key is
  locked; the agent stops and asks the operator to unlock it, then retries
  the identical commit, and never commits with `--no-gpg-sign`.

Examples:

```
fix(container): use correct podman info rootless field path
feat(lane): add imageFromStep step type
test(deploy): add schema-drift integration test
refactor: remove unused hashDir size buffer allocation
doc: update CUE schema workflow instructions
chore: update go directive to 1.26
```
