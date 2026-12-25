// strike is a reproducible, rootless CI/CD lane executor.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/config"
	"github.com/istr/strike/internal/container"
	"github.com/istr/strike/internal/deploy"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/front"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/registry"
	"github.com/istr/strike/internal/transport"
)

// fatalWriter terminates the process if a write fails.
// A non-writable output means the audit trail is broken --
// continuing would produce unauditable results.
type fatalWriter struct{ w io.Writer }

func (f fatalWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		os.Exit(1)
	}
	return n, nil
}

const usage = `strike - reproducible, rootless CI/CD lanes

Usage:
  strike run      [lane.yaml]   Run a lane
  strike validate [lane.yaml]   Validate without running
  strike dag      [lane.yaml]   Show DAG and exit
  strike verify   [flags] <image@digest>     Verify an artifact's attestations

Default file: lane.yaml in the current directory
See docs/CLI-CONVENTIONS.md for verify flags and the UC1/UC2 modes.
`

func main() {
	log.SetFlags(0)
	log.SetOutput(fatalWriter{os.Stderr})

	// The command line and the environment are parsed here, once; every
	// component below receives its part of the result (ADR-049).
	cfg, err := config.Parse(os.Args[1:], os.Environ())
	if errors.Is(err, config.ErrUsage) {
		log.Print(usage)
		os.Exit(1)
	}
	if err != nil {
		log.Fatalf("error: %v", err)
	}

	switch cfg.Command {
	case "verify":
		// Verified statements go to stdout; sentinels and diagnostics go to
		// stderr, through log.
		if verifyErr := runVerify(context.Background(), fatalWriter{os.Stdout}, cfg.Verify, cfg.Lookup, registry.SystemTransports{}, clock.Wait); verifyErr != nil {
			log.Fatalf("error: %v", verifyErr)
		}
	case "validate":
		cmdValidate(cfg.LaneFile)
	case "dag":
		cmdDAG(cfg.LaneFile)
	case "run":
		if runErr := cmdRun(context.Background(), cfg.LaneFile, cfg.Engine, cfg.SourceDate, cfg.Lookup); runErr != nil {
			log.Fatalf("error: %v", runErr)
		}
	}
}

// initEngine connects to the container engine under policy and logs what it
// found. It exits when the engine is unreachable or too old, so a run calls it
// before it holds anything to tear down.
func initEngine(ctx context.Context, cfg config.Engine, policy endpoint.AlgorithmPolicy) container.Engine {
	engine, err := container.New(cfg, policy)
	if err != nil {
		log.Fatalf("error: %v", err)
	}
	if err := engine.Ping(ctx); err != nil {
		log.Fatalf("error: container engine not reachable: %v", err)
	}

	if err := engine.Info(ctx); err != nil {
		log.Fatalf("error: container engine info: %v "+
			"(strike requires Podman >= 5.0; the version gate cannot run without engine info)", err)
	}

	if err := container.RequireVersion(engine, "5.0.0"); err != nil {
		log.Fatalf("error: %v", err)
	}

	if id := engine.Identity(); id != nil {
		if id.Runtime != nil && !id.Runtime.Rootless {
			log.Print("WARN   engine is running as root -- rootless mode recommended")
		}
		switch id.Connection.Type {
		case endpoint.EngineTypeMtls:
			log.Printf("INFO   engine: mTLS, ca=%s (server=%s, client=%s)",
				id.Connection.CATrustType, id.Connection.ServerCertSubject, id.Connection.ClientCertSubject)
		case endpoint.EngineTypeTls:
			log.Printf("INFO   engine: server-TLS, ca=%s (server=%s)",
				id.Connection.CATrustType, id.Connection.ServerCertSubject)
		case endpoint.EngineTypeUnix:
			// No log -- Unix socket is the normal case.
		}
	}
	return engine
}

// validateLane is the single validation gate. Every subcommand passes a
// lane through it before doing anything else, so a lane that does not
// validate yields exactly one error in any subcommand -- never a partial
// DAG dump or a half-started run. The checks are fully offline: file
// resolution, parse, DAG construction, and the leaf-is-deploy policy
// (ADR-039 D5). It returns the resolved file path, parsed lane, and DAG.
func validateLane(path string) (fp lane.FilePath, p *lane.Lane, dg primitive.Digest, idx map[primitive.Identifier]*lane.Step, dag *lane.DAG, err error) {
	fp, err = lane.NewFilePath(path)
	if err != nil {
		return fp, p, dg, idx, dag, err
	}
	p, idx, dg, err = lane.Parse(fp)
	if err != nil {
		return fp, p, dg, idx, dag, err
	}
	if err = lane.ValidateLane(p, idx); err != nil {
		return fp, p, dg, idx, dag, err
	}
	dag, err = lane.Build(p, idx)
	if err != nil {
		return fp, p, dg, idx, dag, err
	}
	err = dag.ValidateDAG(p)
	return fp, p, dg, idx, dag, err
}

func cmdValidate(path string) {
	_, p, _, _, _, err := validateLane(path)
	if err != nil {
		log.Fatalf("error: %v", err)
	}
	log.Printf("ok: %s is valid (%d steps)", sanitizeForLog(path), len(p.Steps))
}

func cmdDAG(path string) {
	_, p, _, _, dag, err := validateLane(path)
	if err != nil {
		log.Fatalf("error: %v", err)
	}

	log.Print("Execution order:")
	for i, name := range dag.Order() {
		nameStr := string(name)
		var deps []string
		for inp := range p.Inputs(name) {
			deps = append(deps, sanitizeForLog(inp.From.Ref()))
		}
		safeName := sanitizeForLog(nameStr)
		if len(deps) > 0 {
			log.Printf("  %d. %s <- %v", i+1, safeName, deps)
		} else {
			log.Printf("  %d. %s", i+1, safeName)
		}
	}

	// The tree is multi-line: sanitize each line's content, but keep the
	// structural newlines so the graph layout survives the control-char guard.
	log.Print("\nDependency graph:")
	var tree strings.Builder
	for i, line := range strings.Split(dag.Tree(), "\n") {
		if i > 0 {
			tree.WriteByte('\n')
		}
		tree.WriteString(sanitizeForLog(line))
	}
	log.Print(tree.String())
}

// cmdRun executes a lane and returns the aggregated failure, if any. It
// returns rather than exiting so that the teardown it defers -- capsule
// stop, trust-volume removal, front and CA close -- runs on every path,
// including a failed run. The caller turns the error into the exit code.
// sourceDate is the source date strike parsed when it started; a malformed
// SOURCE_DATE_EPOCH has failed strike before the lane is read (ADR-059 D7),
// and the deploy stamps the value it is handed. env looks up the environment
// strike read when it started: every secret the lane declares, and the agent
// socket of a lane with an ssh peer, is read through it once, after the lane
// is read and before anything else, and the tokens a deploy presents are
// checked there (ADR-049, ADR-058 D4, ADR-038 D3). engineSettings are the
// settings of the container engine: the run connects to it after these checks,
// because the lane narrows that connection as it narrows every other (ADR-062,
// amendment 2026-12-24).
func cmdRun(ctx context.Context, path string, engineSettings config.Engine, sourceDate clock.Time, env func(string) (string, bool)) error {
	fp, p, laneDigest, idx, dag, err := validateLane(path)
	if err != nil {
		return err
	}

	laneDir := filepath.Dir(fp.String())
	secrets, registryTokens, builderToken, agentSock, err := readCredentials(p, laneDir, env)
	if err != nil {
		return err
	}

	policy := p.Algorithm.Policy()
	engine := initEngine(ctx, engineSettings, policy)
	dialer, resolverID, err := initDialer(ctx, p, policy)
	if err != nil {
		return err
	}

	ca, caCleanup, caErr := initLaneCA(p)
	if caErr != nil {
		return caErr
	}
	defer caCleanup()

	// readCredentials returns an agent socket for a lane with an ssh peer alone.
	ft, frontCleanup, frontErr := initFront(ctx, agentSock != "", policy)
	if frontErr != nil {
		return frontErr
	}
	defer frontCleanup()

	rc := &runContext{
		ctx:            ctx,
		engine:         engine,
		lane:           p,
		laneDigest:     laneDigest,
		dag:            dag,
		stepIndex:      idx,
		regClient:      &registry.Client{Engine: engine},
		engineID:       engine.Identity(),
		ca:             ca,
		front:          ft,
		dialer:         dialer,
		reads:          registry.NewReads(dialer, p, registryTokens),
		registryTokens: registryTokens,
		runtime:        lane.NewRuntime(dag),
		capsules:       map[primitive.Identifier]*capsule.NetworkCapsule{},
		resolverID:     resolverID,
		laneDir:        laneDir,
		sourceDate:     sourceDate,
		secrets:        secrets,
		builderToken:   builderToken,
		agentSock:      agentSock,
	}

	if capsErr := rc.buildCapsules(ctx); capsErr != nil {
		return capsErr
	}
	defer rc.stopCapsules()

	trust, trustErr := rc.planTrustVolumes(ctx, ca.PublicCertPEM())
	if trustErr != nil {
		return trustErr
	}
	defer rc.removeTrustVolumes(context.Background(), trust)
	rc.trust = trust

	// Setup is complete: start serving the front. Until now it is bound (its
	// address was available to setup) but not accepting; the accept loop
	// begins only after all setup state is frozen (ADR-038 D2, bind-then-
	// serve).
	ft.Start(ctx)

	// Fire-at-zero walk: roots fire, each completion decrements its successors,
	// and the goroutine that drives a node's in-degree to zero fires it. The
	// container engine is the worker, so parallelism is the DAG's antichain
	// width with no pool or bound. Failure is fail-fast but branch-local: a
	// step whose predecessor (or own execution) failed is skipped, but every
	// node still fires, so the walk always drains.
	runErr := rc.runtime.Run(rc.runStep)

	// Report-at-drain: a single-threaded sweep dumps the final per-step records
	// (STATE) for debugging and CI artifact collection, then the run exits with
	// the aggregated failure of any step. The dump is sanitized -- lane step and
	// output ids are constrained ASCII, but the debug line still goes through the
	// same control-character guard as every other lane-derived log.
	stateJSON, err := rc.runtime.JSON()
	if err != nil {
		return fmt.Errorf("marshal lane state: %w", err)
	}
	log.Printf("STATE  %s", sanitizeForLog(string(stateJSON)))

	return runErr
}

// readCredentials reads the credentials of the run once, through env and
// through the lane directory for a file:// source: every secret the lane
// declares (ADR-049); the tokens a deploy presents, the registry token of
// each deploy target and the builder's identity token, which it checks
// (ADR-058 D4); and, for a lane with an ssh peer, the host ssh-agent socket
// SSH_AUTH_SOCK names, which must be set and not empty (ADR-038 D3). It
// returns the secrets, the registry tokens keyed by target authority, the
// builder token, and the agent socket, empty for a lane without an ssh peer.
// The lane directory is open only while the secrets are read.
func readCredentials(p *lane.Lane, laneDir string, env func(string) (string, bool)) (map[primitive.Identifier]lane.SecretString, map[string]lane.SecretString, lane.SecretString, string, error) {
	laneRoot, err := os.OpenRoot(laneDir)
	if err != nil {
		return nil, nil, lane.SecretString{}, "", fmt.Errorf("open lane root: %w", err)
	}
	defer closer.Warn(laneRoot, "lane root")
	secrets, err := lane.ReadSecrets(p.Secrets, env, laneRoot)
	if err != nil {
		return nil, nil, lane.SecretString{}, "", err
	}
	registryTokens, err := deploy.ReadRegistryTokens(p, secrets)
	if err != nil {
		return nil, nil, lane.SecretString{}, "", err
	}
	builderToken, err := deploy.ReadBuilderToken(p, secrets)
	if err != nil {
		return nil, nil, lane.SecretString{}, "", err
	}
	for _, s := range p.Steps {
		for _, peer := range s.Peers {
			sp, ok := peer.(endpoint.SSH)
			if !ok {
				continue
			}
			agentSock, set := env("SSH_AUTH_SOCK")
			switch {
			case !set:
				return nil, nil, lane.SecretString{}, "", fmt.Errorf("step %q: ssh peer %q declared but SSH_AUTH_SOCK not set in strike process environment", s.ID, sp.Address.Host)
			case agentSock == "":
				return nil, nil, lane.SecretString{}, "", fmt.Errorf("step %q: ssh peer %q declared but SSH_AUTH_SOCK set but empty in strike process environment", s.ID, sp.Address.Host)
			}
			return secrets, registryTokens, builderToken, agentSock, nil
		}
	}
	return secrets, registryTokens, builderToken, "", nil
}

// initDialer builds the lane's dialer and runs the pre-flight resolver
// probe on it. The dialer is the run's single owner of the resolved-and-
// verified dial, so what the probe verifies is the path every later lane
// dial takes; it is returned for the run context to carry. policy is what the
// connections of the run admit (ADR-062).
//
// lane.Parse is a pure offline check; resolver reachability is an
// environmental property and therefore lives here, at run start, not in
// Parse. See docs/ADR-028-step-container-egress-mediation.md, "Operational
// requirement: a reachable DoT resolver", for the rationale. The probe also
// captures the resolver's observed TLS identity, recorded in the deploy
// attestation per ADR-030.
func initDialer(ctx context.Context, p *lane.Lane, policy endpoint.AlgorithmPolicy) (*transport.Dialer, transport.ConnectionIdentity, error) {
	dialer, err := transport.NewDialer(p.Resolver, policy)
	if err != nil {
		return nil, transport.ConnectionIdentity{}, err
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 5*clock.Second)
	resolverID, probeErr := dialer.Probe(probeCtx)
	probeCancel()
	return dialer, resolverID, probeErr
}

// initLaneCA creates the lane-wide ephemeral CA. The returned cleanup
// function closes the CA.
func initLaneCA(p *lane.Lane) (*transport.EphemeralCA, func(), error) {
	ca, caErr := transport.New(p.ID)
	if caErr != nil {
		return nil, nil, fmt.Errorf("ephemeral CA: %w", caErr)
	}
	// Hand the cleanup closure the value as an io.Closer, not the concrete
	// *transport.EphemeralCA: closer.Warn is polymorphic over io.Closer, and
	// holding the interface keeps the foundation closer from acquiring a
	// call-graph edge onto transport under deepScan (ADR-044).
	var c io.Closer = ca
	return ca, func() { closer.Warn(c, "ephemeral CA") }, nil
}

// initFront binds the lane-run control-plane front (ADR-038 D2) to a host-
// loopback listener; it accepts connections once the caller starts it. Its host
// keys are generated only for a lane with an ssh peer (ADR-062, amendment
// 2026-12-23): without one no step container connects to it. policy is what it
// admits. The returned cleanup closes it.
func initFront(ctx context.Context, sshPeer bool, policy endpoint.AlgorithmPolicy) (*front.Front, func(), error) {
	var hostKeys []ssh.Signer
	if sshPeer {
		var keyErr error
		if hostKeys, keyErr = front.GenerateHostKeys(policy.SSHHostKey); keyErr != nil {
			return nil, nil, keyErr
		}
	}
	ft, ftErr := front.New(ctx, hostKeys, policy)
	if ftErr != nil {
		return nil, nil, fmt.Errorf("front: %w", ftErr)
	}
	log.Printf("FRONT  bound @ %s", ft.Addr())
	// io.Closer, not the concrete *front.Front, for the same reason as the CA
	// cleanup in initLaneCA: keep the foundation closer free of a deepScan
	// call-graph edge onto services (ADR-044).
	var c io.Closer = ft
	return ft, func() { closer.Warn(c, "front") }, nil
}
