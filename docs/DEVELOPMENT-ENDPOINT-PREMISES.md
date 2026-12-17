# Development endpoint premises

This is the operating procedure for the development environment that
[ADR-055](ADR-055-hardened-endpoint-development-premise.md) names as the
reference. The ADR is the record and the reasoning; this document is the
how. Where the two disagree, the ADR wins and this document is wrong.

## The endpoint

Development, gating, bootstrapping, and release happen on a hardened
endpoint on which exactly four capabilities exist:

1. a rootless container engine, reachable through its socket;
2. an IDE;
3. a git client;
4. an AI coding agent integrated into the IDE, running inside a container the
   engine starts.

Nothing else is installed or installable, and nothing the operator can write
is executable. This is the README's first sentence -- "no local toolchain" --
applied to the project's own development. A machine with more than these four
capabilities is a convenience, and nothing in the project may depend on the
convenience. When a step in this document works on such a machine and cannot
work on the endpoint, the document says so.

"Toolchain" means "image": the Go toolchain, the linters, the CUE tooling,
the agent's runtime, and strike itself exist only as digest-pinned images
reached through the engine.

## Where the endpoint lives

The endpoint is a Linux environment (ADR-055 D8). On a Linux workstation it
is the workstation. Where the workstation runs macOS or Windows, it is a
local guest whose lifecycle the operator owns, and the workstation
contributes exactly two things: a hypervisor and the editor's user
interface.

| Workstation | Endpoint                                  |
| ----------- | ----------------------------------------- |
| Linux       | the workstation                           |
| macOS       | a Linux guest on Virtualization.framework |
| Windows     | a Linux guest on Hyper-V                  |

The working tree lives on the endpoint's own filesystem and arrives there
by git, never through a shared workstation directory. This is not a
preference. On Windows the workstation's path grammar is not a valid
container path, so the tree cannot be bound at its own path; and the
`noexec` property and the integration-test constraint below are properties
of the endpoint's own mount options, which a shared directory does not
carry. Sharing a workstation directory into the endpoint breaks all three
at once, and it is the layer the engine's own file-sharing defects live in.

Where the workstation does not run Linux, the editor connects to the
endpoint first and opens the working tree there; the dev container is then
started on the endpoint exactly as on a Linux workstation. Nothing below
varies by workstation operating system.

Two cautions. A guest that a container tool creates and recreates for its
own purposes is not a place to keep a working tree -- own the guest. And on
Windows, Hyper-V and WSL container machines cannot run at the same time.

## The dev container

The editor's user interface runs on the workstation. Its server, terminal,
language services, extensions, the agent, the toolchain, and git run inside
a container declared in `.devcontainer/` against the Dev Containers
specification, started on the endpoint. The working tree is bind-mounted
into the container at its endpoint path; the endpoint engine's socket is
bind-mounted in and exposed as `CONTAINER_HOST`; the container shares the
endpoint's network namespace. A container started from inside it is a
sibling on the endpoint engine, and the controller's loopback is the
endpoint's loopback -- both are load-bearing for strike's mediator and
resolver (ADR-028), not tuning.

Prerequisites on the endpoint:

- The rootless engine serves its socket at `$XDG_RUNTIME_DIR/podman.sock`,
  from a long-running user process the session starts:

  ```sh
  podman system service --time=0 unix://$XDG_RUNTIME_DIR/podman.sock
  ```

  systemd is neither required nor wanted. It is not one of the four
  capabilities, the reference endpoint does not run it, and nothing in this
  document depends on an init system: the socket is a process, not a unit.
  podman's own socket unit would serve `$XDG_RUNTIME_DIR/podman/podman.sock`
  instead; that path is not the premise, and the two are not
  interchangeable.

  The dev container definition names the socket through
  `${localEnv:XDG_RUNTIME_DIR}`, which every login session sets, and it
  carries no project-specific variable. An unset variable expands to the
  empty string, and the engine then rejects the whole invocation with
  `host directory cannot be empty`, which names neither the variable nor
  the mount it came from.

- The editor's Dev Containers implementation is pointed at the podman binary
  (in VS Code: the `dev.containers.dockerPath` setting set to `podman`).

Where the endpoint is a guest, connect the editor to it first. Then open
the repository folder and reopen it in the container. The editor builds the
image through the engine (`podman build` is engine functionality and is the
only build path on the endpoint), starts the container, and installs its
own server and the agent extension into it. Nothing executable lands on the
workstation, and nothing but the editor protocol crosses the hypervisor
boundary.

The container runs as `dev`, uid 1000, with the endpoint user's identity
mapped onto it (`--userns=keep-id:uid=1000,gid=1000`), so files it writes in
the working tree belong to the endpoint user.

### What the image contains

The image is built from `.devcontainer/Containerfile` and is composed, not
pulled (ADR-055 D3). Every stage starts from the `cgr.dev` static base and
takes its files by `COPY` from `cgr.dev` images or by `ADD` under a checksum;
every source is pinned by its linux/amd64 manifest digest. No package manager
runs, and no Dev Containers feature is used. A `cgr.dev` Go image is a copy
source only: it sets `GODEBUG=tarinsecurepath=0,zipinsecurepath=0`, which
changes how strike reads archives, and no image the tree builds sets GODEBUG.

The image carries exactly this tool set:

- `bash`, which is also `sh`, and the busybox applets standing in for
  coreutils, `grep` and `find`;
- `python3`, for the roadmap script;
- `make`;
- `git`, reading remotes over HTTPS;
- `curl`;
- `gpg`, signing commits through the host's gpg-agent, which the editor
  forwards into the container; the key stays on the host;
- `go` and `gofmt`, `golangci-lint`, `govulncheck`, `cosign`;
- `claude` and `vibe-acp`, the agents;
- `podman`, a static remote client, and `docker-compose`, the provider
  `podman compose` finds, both reaching the endpoint engine through the
  mounted socket;
- a CA bundle and terminfo.

It also carries the libraries the editor's server needs and the static base
lacks: the C++ runtime, `libgcc_s` and `libutil`, copied from the `cgr.dev` Go
image. The editor installs that server into the container when it attaches,
and no digest pins it; the closure was measured against server version
1.145.2, and an editor update can need more. The native broker of the editor's
Microsoft authentication extension stays unloadable: it needs GTK 3,
WebKitGTK, libsoup, libsecret, GLib, X11, D-Bus and OpenSSL 3, which no
`cgr.dev` source carries, and the server starts without it. The native audio
capture of the Claude Code extension stays unloadable as well: it needs ALSA's
`libasound.so.2`, and the container has no sound device for it to read.

The image's OpenSSL is version 4, from the `cgr.dev` python image. The
editor's server checks the signature of every extension it installs with a
bundled .NET binary, `vsce-sign`, whose runtime looks up `libssl.so.3` and
older names only and aborts when it finds none; the server then reports
`UnknownError`, and the editor downloads the extension on the workstation and
installs it from there. `.devcontainer/devcontainer.json` therefore sets
`CLR_OPENSSL_VERSION_OVERRIDE=4`, the .NET runtime's switch for the `libssl`
version it loads, so the check runs inside the container against the image's
OpenSSL. OpenSSL 4 is outside the versions .NET supports. Measured against
server version 1.145.2 and extension version 2.1.322, the check accepts the
published package and rejects both a package with one changed byte and a
signature archive whose manifest carries one changed digest; a required
OpenSSL function that is missing aborts the check at startup instead of
passing it. The value is the major version of the image's `libssl`: when an
image update moves that version, the value moves with it, or the check aborts
again and installs fall back to the workstation.

It carries no C toolchain, so cgo fails inside it. The Go tools are built
from source in a separate stage, so the Go checksum database pins every
module and their caches stay out of the image. The agent is the native binary
of its version-pinned linux-x64 package; the podman client and the compose
provider are static release binaries; all three are fetched under checksums.
A tool the work needs and the image lacks is added to the Containerfile by a
reviewed change, never installed into a running container.

The race detector needs cgo and a C compiler, so `go test -race` does not run
in the dev container. `make test` and `make integration` build the race image
from `.devcontainer/race/Containerfile` -- the same Go toolchain plus the C
toolchain, composed the same way, without GODEBUG -- and run the tests in it
as a sibling: the working tree at its endpoint path, host networking, the
engine socket at the endpoint path the engine reports for itself, and the
named volumes `strike-race-gomod` and `strike-race-gocache` as its caches.
The race image runs as root, which under a rootless engine is the endpoint
user; that is what reaches the socket.

## Two gates, and where each runs

**The working-tree gate** runs inside the dev container over the
uncommitted, bind-mounted tree: after every code change and before
submitting. It is the gate `AGENTS.md#build-and-gates` names, run inside the
container rather than on the endpoint. It is unattested and discretionary;
its job is the correctness of a change.

**The commit gate** is a strike lane over a pushed, content-addressed
revision, terminating in a registry deploy under the live keyless chain
(ADR-040). It is attested and structural: it blocks merge. The same lane file
runs from the dev container against the endpoint engine and from a forge
runner. Its job is proof over a revision.

Neither substitutes for the other. A lane cannot see an uncommitted tree
(ADR-011); the working-tree gate cannot attest. A commit gate that fails
after a green working-tree gate is a round trip, not a defect on `main`.

## Build outputs never target the working tree

The working tree's bind mount inherits the endpoint's `noexec`. A binary
built into it cannot be executed, not even inside the container. `go test`,
`go run`, `go generate`, and the `go tool` gates are unaffected: their
binaries live under the container's own temporary and cache directories.
`go build` is affected; build into a container-local path:

```sh
go build -o /tmp/strike ./cmd/strike
```

The bootstrap Containerfile is unaffected: it builds inside its own image
stage.

## Integration tests from the dev container

The hermetic suite (`STRIKE_INTEGRATION=0`) runs unchanged inside the
container. The integration suite runs against the endpoint engine through
the mounted socket and against the sigstore harness on the endpoint's
loopback; host networking makes both reachable.

The integration suite also reaches public endpoints and verifies them against
roots the lanes pin: the DoT resolver one.one.one.one, github.com, cgr.dev and
the Google hosts. A pinned root is a measurement of a live chain, and the
operator of an endpoint may move it to another root without notice. A
failure that reads "certificate signed by unknown authority" from a resolver
probe is that, and no property of the endpoint: measure the chain the host now
serves and replace the pinned root (internal/testutil, bootstrap/lane.cue and
the allowlist of tools/lintdoc), as the SSL.com root of the resolver was
replaced on 2026-12-17. Nothing in the race image bears on it, since the lanes
carry their own anchors.

No test binds a host path into a step container. Like production strike,
the integration tests seed their inputs into an engine volume and read
results back from the stopped container's archive (ADR-035), so the suite
needs no scratch directory that the endpoint engine can see and no
`GOTMPDIR` setting. This resolves ADR-055 M7.

## Secrets

The dev container protects the endpoint. It does not protect what lies
inside it: the agent can read anything mounted or injected into the
container. No long-lived secret is mounted into it -- not an SSH key, not a
cloud credential file. The two OIDC tokens a registry deploy needs, the
builder's for Fulcio and the registry's for the push, are minted for one
lane run, injected into that run's environment, and never persisted in the
container or the tree.

## Bootstrapping strike on the endpoint

`podman build` of `bootstrap/Containerfile` is the only path to a strike
binary on the endpoint, so that file is on the critical path of everything
downstream. It builds the tree it pins and renders the bootstrap lane into
the stage_1 image, whose default command runs that lane; the README, section
Bootstrap, gives the build and run lines.

The stage_1 image runs as a sibling of its steps on the endpoint engine,
like the dev container. The run line is measured
([ADR-055](ADR-055-hardened-endpoint-development-premise.md), amendment of
2026-10-24) against a stage_1 built on the static base:

```sh
podman run --rm \
  --userns=keep-id:uid=65532,gid=65532 \
  --network=host \
  -v "$XDG_RUNTIME_DIR/podman.sock:/run/podman/podman.sock" \
  -e CONTAINER_HOST=unix:///run/podman/podman.sock \
  -e SIGSTORE_ID_TOKEN \
  -e REGISTRY_ID_TOKEN \
  strike:stage_1
```

Each part is load-bearing:

- **The user mapping.** The image runs as its own user, 65532. Plain
  `--userns=keep-id` leaves the process there while the socket belongs to
  the endpoint user, and strike refuses a socket its process does not own.
  `keep-id:uid=65532,gid=65532` places the endpoint user on the image's user.
- **Host networking.** strike's resolver and mediator listen on the
  controller's loopback, and pasta forwards every step to the endpoint's
  loopback. Without host networking the two are different loopbacks and
  every step's name resolution times out.
- **The tokens.** `REGISTRY_ID_TOKEN` and `SIGSTORE_ID_TOKEN` are read and
  checked once when the run starts, and a run whose token is missing or
  invalid fails before any step. Steps inherit neither. Any
  holder of the engine socket can read them in the container's inspect until
  the container is removed, so mint them for one run and keep `--rm`.

Run one strike controller per endpoint at a time until item-0161 lands: all
controllers share the loopback, and their resolver and mediator ports
collide.
