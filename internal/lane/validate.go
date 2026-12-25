package lane

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
)

// ValidateLane is the lane-structure validation phase. It runs between Parse
// and Build over the parsed lane and its step index: the pure-lane validators
// and the reference-integrity checks, which hold every imageFromStep, input,
// pack-file and deploy-artifact reference to a known step and output. Build
// assumes a lane that has passed this gate. The leaf-topology validators need
// the built graph and stay on the DAG.
func ValidateLane(p *Lane, index map[primitive.Identifier]*Step) error {
	if err := validateDeclarations(p); err != nil {
		return err
	}
	if err := ValidatePaths(p); err != nil {
		return err
	}
	if err := validateOutputIDDisjointness(p); err != nil {
		return err
	}
	if err := validateImageFromRefs(p, index); err != nil {
		return err
	}
	if err := validateInputRefs(p, index); err != nil {
		return err
	}
	if err := validatePackFileRefs(p, index); err != nil {
		return err
	}
	if err := validateDeployArtifactRefs(p, index); err != nil {
		return err
	}
	if err := validateProvenancePaths(p); err != nil {
		return err
	}
	if err := validateMountDisjointness(p); err != nil {
		return err
	}
	if err := validateDefaultPorts(p); err != nil {
		return err
	}
	if err := validatePeerAnchors(p); err != nil {
		return err
	}
	if err := validateBaseSBOMTrustAnchor(p); err != nil {
		return err
	}
	return validateRegistries(p)
}

// validateDeclarations runs the checks that read the lane's declarations
// alone and need nothing from the step index or the DAG: the step kind, the
// deploy presence and method, the resolver, every signer identity, every
// token a deploy reads, every trust anchor, and every SSH host key. They come
// first so a bad declaration is reported as such rather than as whatever a
// later validator happens to reach.
func validateDeclarations(p *Lane) error {
	if err := validateStepKindDisjointness(p); err != nil {
		return err
	}
	if err := validateDeployPresence(p); err != nil {
		return err
	}
	if err := validateDeployImplemented(p); err != nil {
		return err
	}
	if err := validateResolver(p); err != nil {
		return err
	}
	if err := validateSignerIdentities(p); err != nil {
		return err
	}
	if err := validateDeployToken(p, p.OIDC.Token, "oidc token"); err != nil {
		return err
	}
	if err := validateRegistryCredentials(p); err != nil {
		return err
	}
	if err := validateSecretReferences(p); err != nil {
		return err
	}
	if err := validateSecretDeclarations(p); err != nil {
		return err
	}
	if err := validateTrustAnchors(p); err != nil {
		return err
	}
	return validateHostKeys(p)
}

// validateSecretReferences checks that every secret a step references is
// declared in lane.secrets: a run reads every declared secret before its
// first step, and a step takes its secrets from what was read (ADR-049).
func validateSecretReferences(p *Lane) error {
	for _, s := range p.Steps {
		for _, ref := range s.Secrets {
			if _, ok := p.Secrets[ref.Name]; !ok {
				return fmt.Errorf("step %q: secret %q is not declared in lane.secrets", s.ID, ref.Name)
			}
		}
	}
	return nil
}

// validateSecretDeclarations checks that every secret lane.secrets declares
// is referenced: by a step, as the oidc token, or as the token of a registry
// credential. A declaration nothing references is a dangling secret
// declaration, and a run would read a secret no part of the lane uses.
func validateSecretDeclarations(p *Lane) error {
	referenced := map[primitive.Identifier]bool{p.OIDC.Token: true}
	for _, s := range p.Steps {
		for _, ref := range s.Secrets {
			referenced[ref.Name] = true
		}
		if s.Deploy == nil {
			continue
		}
		if reg, ok := s.Deploy.Method.(DeployRegistry); ok {
			referenced[reg.Target.Credential.Token] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.Secrets)) {
		if !referenced[name] {
			return fmt.Errorf("secret %q is declared in lane.secrets and referenced by no step, oidc token or registry credential", name)
		}
	}
	return nil
}

// validateSignerIdentities checks every declared signer identity -- the oidc
// identity and pins, and each base-SBOM signer's identity and pins -- against
// the grammars the schema documents but does not encode: StringOrURI (RFC
// 7519) for an identity, URIReference (RFC 3986) for a URI pin. The oidc pins
// must name the source, sourceRepositoryRef or sourceRepositoryDigest
// (ADR-057 D2); a base-SBOM signer's pins carry no minimum.
func validateSignerIdentities(p *Lane) error {
	if err := p.OIDC.Identity.Validate(); err != nil {
		return fmt.Errorf("oidc identity %q: %w", p.OIDC.Identity, err)
	}
	if err := validateExtensionURIs(&p.OIDC.Extensions); err != nil {
		return fmt.Errorf("oidc extensions %w", err)
	}
	if p.OIDC.Extensions.SourceRepositoryRef == nil && p.OIDC.Extensions.SourceRepositoryDigest == nil {
		return fmt.Errorf("oidc extensions: declare sourceRepositoryRef or sourceRepositoryDigest")
	}
	for i, s := range p.BaseSBOMSigners {
		if err := s.Identity.Validate(); err != nil {
			return fmt.Errorf("baseSbomSigners[%d] identity %q: %w", i, s.Identity, err)
		}
		if s.Extensions == nil {
			continue
		}
		if err := validateExtensionURIs(s.Extensions); err != nil {
			return fmt.Errorf("baseSbomSigners[%d] extensions %w", i, err)
		}
	}
	return nil
}

// validateExtensionURIs checks the URI-reference pins of an extension block.
func validateExtensionURIs(ext *FulcioExtensions) error {
	if ext.SourceRepositoryURI != nil {
		if err := ext.SourceRepositoryURI.Validate(); err != nil {
			return fmt.Errorf("sourceRepositoryURI %q: %w", *ext.SourceRepositoryURI, err)
		}
	}
	if ext.BuildConfigURI != nil {
		if err := ext.BuildConfigURI.Validate(); err != nil {
			return fmt.Errorf("buildConfigURI %q: %w", *ext.BuildConfigURI, err)
		}
	}
	return nil
}

// validateDeployToken checks a token the control plane reads from
// lane.secrets at the deploy: it is declared, and no step references it, so
// it reaches the deploy and never a step container (ADR-058 D1, D4). role
// names the token in the errors.
func validateDeployToken(p *Lane, name primitive.Identifier, role string) error {
	if _, ok := p.Secrets[name]; !ok {
		return fmt.Errorf("%s %q is not declared in lane.secrets", role, name)
	}
	for _, s := range p.Steps {
		for _, ref := range s.Secrets {
			if ref.Name == name {
				return fmt.Errorf("step %q: secret %q is the %s and must not reach a step container", s.ID, ref.Name, role)
			}
		}
	}
	return nil
}

// validateRegistryCredentials checks the token every registry deploy's
// credential names, as validateDeployToken does, and refuses the oidc token:
// the registry token is minted for the registry's own audience, and the
// builder token is never presented to a registry (ADR-058 D3).
func validateRegistryCredentials(p *Lane) error {
	for _, s := range p.Steps {
		if s.Deploy == nil {
			continue
		}
		reg, ok := s.Deploy.Method.(DeployRegistry)
		if !ok {
			continue
		}
		token := reg.Target.Credential.Token
		if token == p.OIDC.Token {
			return fmt.Errorf("deploy step %q: the registry credential names the oidc token %q, which is never presented to a registry", s.ID, token)
		}
		if err := validateDeployToken(p, token, "registry token"); err != nil {
			return fmt.Errorf("deploy step %q: %w", s.ID, err)
		}
	}
	return nil
}

// validateImageFromRefs checks that each step's imageFromStep references a known
// pack step, the only step whose output is an image (ADR-046).
func validateImageFromRefs(p *Lane, index map[primitive.Identifier]*Step) error {
	for _, s := range p.Steps {
		if s.ImageFromStep == nil {
			continue
		}
		from := *s.ImageFromStep
		fromStep, ok := index[from]
		if !ok {
			return fmt.Errorf("step %q: imageFromStep references unknown step %q", s.ID, from)
		}
		if fromStep.Pack == nil {
			return fmt.Errorf("step %q: imageFromStep %q is not a pack step", s.ID, from)
		}
	}
	return nil
}

// validateInputRefs checks that each input references a known step and output,
// and that a subpath is not applied to a file output.
func validateInputRefs(p *Lane, index map[primitive.Identifier]*Step) error {
	for _, s := range p.Steps {
		for _, inp := range s.Inputs {
			fromStep, ok := index[inp.From.Step]
			if !ok {
				return fmt.Errorf("step %q: input at %q references unknown step %q",
					s.ID, inp.Mount, inp.From.Step)
			}
			out := findOutput(fromStep, inp.From.Output)
			if out == nil {
				return fmt.Errorf("step %q: input at %q: output %q not found in step %q",
					s.ID, inp.Mount, inp.From.Output, inp.From.Step)
			}
			if inp.Subpath != nil && out.Type == "file" {
				return fmt.Errorf("step %q: input at %q: subpath %q not allowed on file output %q.%q",
					s.ID, inp.Mount, *inp.Subpath, inp.From.Step, inp.From.Output)
			}
		}
	}
	return nil
}

// validatePackFileRefs checks that each pack file references a known step and
// output.
func validatePackFileRefs(p *Lane, index map[primitive.Identifier]*Step) error {
	for _, s := range p.Steps {
		if s.Pack == nil {
			continue
		}
		for _, f := range s.Pack.Files {
			fromStep, ok := index[f.From.Step]
			if !ok {
				return fmt.Errorf("step %q: pack file references unknown step %q", s.ID, f.From.Step)
			}
			if findOutput(fromStep, f.From.Output) == nil {
				return fmt.Errorf("step %q: pack file output %q not found in step %q",
					s.ID, f.From.Output, f.From.Step)
			}
		}
	}
	return nil
}

// validateDeployArtifactRefs checks a step's deploy artifacts map (ADR-051
// D9): every entry references a known step and, per arm, an existing output
// -- the image of the producing pack step when output is absent, a declared
// file or directory output when present -- no two entries reference the
// same output, and the registry-method structural rules hold, the
// reproduction gate among them. Kubernetes cardinality and containment are
// settled by the kubernetes rewiring, not here.
func validateDeployArtifactRefs(p *Lane, index map[primitive.Identifier]*Step) error {
	for _, s := range p.Steps {
		if s.Deploy == nil {
			continue
		}
		if err := validateArtifactEntries(&s, index); err != nil {
			return err
		}
		reg, ok := s.Deploy.Method.(DeployRegistry)
		if !ok {
			continue
		}
		if err := validateRegistryArtifacts(&s, index); err != nil {
			return err
		}
		if err := validateReproducedBy(&s, reg, index); err != nil {
			return err
		}
	}
	return nil
}

// validateReproducedBy checks the reproduction gate of a registry deploy
// (ADR-009): reproducedBy, when present, names a known pack step, the only
// step whose output is an image (ADR-046), and not the step of the deploy's
// own image arm, which would compare an image with itself.
func validateReproducedBy(s *Step, reg DeployRegistry, index map[primitive.Identifier]*Step) error {
	if reg.ReproducedBy == nil {
		return nil
	}
	rep := *reg.ReproducedBy
	repStep, ok := index[rep]
	if !ok {
		return fmt.Errorf("step %q: reproducedBy references unknown step %q", s.ID, rep)
	}
	if repStep.Pack == nil {
		return fmt.Errorf("step %q: reproducedBy %q is not a pack step", s.ID, rep)
	}
	for _, ref := range s.Deploy.Artifacts {
		if ref.Output == nil && ref.Step == rep {
			return fmt.Errorf(
				"step %q: reproducedBy %q names the image arm; it must name a second build of that image", s.ID, rep)
		}
	}
	return nil
}

// validateArtifactEntries checks reference integrity and uniqueness of one
// step's artifacts entries, in sorted name order for deterministic errors.
// The uniqueness key reuses the dotted step.output encoding: #Identifier
// excludes '.', so an image arm's "step." cannot collide with a region key.
func validateArtifactEntries(s *Step, index map[primitive.Identifier]*Step) error {
	seen := map[string]primitive.Identifier{}
	for _, name := range slices.Sorted(maps.Keys(s.Deploy.Artifacts)) {
		ref := s.Deploy.Artifacts[name]
		fromStep, ok := index[ref.Step]
		if !ok {
			return fmt.Errorf(
				"step %q: deploy artifact %q references unknown step %q", s.ID, name, ref.Step)
		}
		key := string(ref.Step) + "."
		if ref.Output == nil {
			if fromStep.Pack == nil {
				return fmt.Errorf(
					"step %q: deploy artifact %q: step %q is not a pack step", s.ID, name, ref.Step)
			}
		} else {
			if findOutput(fromStep, *ref.Output) == nil {
				return fmt.Errorf(
					"step %q: deploy artifact %q: output %q not found in step %q", s.ID, name, *ref.Output, ref.Step)
			}
			key += string(*ref.Output)
		}
		if prev, dup := seen[key]; dup {
			return fmt.Errorf(
				"step %q: deploy artifacts %q and %q reference the same output of step %q", s.ID, prev, name, ref.Step)
		}
		seen[key] = name
	}
	return nil
}

// validateRegistryArtifacts enforces the registry-method structure (ADR-051
// D9): a non-empty map, exactly one image arm (the pushed subject), and every
// region packed into the pushed image. The pushed image is a pack step's:
// validateArtifactEntries admits only a pack step as the image arm (ADR-046).
func validateRegistryArtifacts(s *Step, index map[primitive.Identifier]*Step) error {
	if len(s.Deploy.Artifacts) == 0 {
		return fmt.Errorf("step %q: registry deploy requires a non-empty artifacts map", s.ID)
	}
	var imageArm primitive.Identifier
	images := 0
	for _, name := range slices.Sorted(maps.Keys(s.Deploy.Artifacts)) {
		if s.Deploy.Artifacts[name].Output == nil {
			images++
			imageArm = s.Deploy.Artifacts[name].Step
		}
	}
	if images != 1 {
		return fmt.Errorf(
			"step %q: registry deploy requires exactly one image-arm artifacts entry, got %d", s.ID, images)
	}
	pushStep := index[imageArm]
	for _, name := range slices.Sorted(maps.Keys(s.Deploy.Artifacts)) {
		ref := s.Deploy.Artifacts[name]
		if ref.Output == nil {
			continue
		}
		if !packCovers(pushStep, ref) {
			return fmt.Errorf(
				"step %q: deploy artifact %q: output %s.%s is not packed into the pushed image %q", s.ID, name, ref.Step, *ref.Output, imageArm)
		}
	}
	return nil
}

// packCovers reports whether the pushed pack step consumes the region's
// output through pack.files, which is what makes the region's bytes part of
// the pushed payload by construction (ADR-051 D9).
func packCovers(pushStep *Step, ref ArtifactRef) bool {
	for _, f := range pushStep.Pack.Files {
		if f.From.Step == ref.Step && f.From.Output == *ref.Output {
			return true
		}
	}
	return false
}

// findOutput returns a pointer to the FileOutput with the given name,
// or nil if not found. The returned pointer aliases into s.Outputs,
// so callers must not mutate s afterwards.
func findOutput(s *Step, name primitive.Identifier) *FileOutput {
	for i := range s.Outputs {
		if s.Outputs[i].ID == name {
			return &s.Outputs[i]
		}
	}
	return nil
}

// validateOutputIDDisjointness rejects a step whose outputs declare the same
// id twice. The output id is the per-step addressing key for an output and its
// layer: a duplicate would alias output resolution (findOutput returns the
// first match) and overwrite the lane-state registration keyed by that id, so
// one output would silently vanish. Distinct ids may still share a path
// basename; only ids must be disjoint (ADR-046).
func validateOutputIDDisjointness(p *Lane) error {
	for _, s := range p.Steps {
		seen := make(map[primitive.Identifier]struct{}, len(s.Outputs))
		for _, out := range s.Outputs {
			if _, dup := seen[out.ID]; dup {
				return fmt.Errorf("step %q: duplicate output id %q", s.ID, out.ID)
			}
			seen[out.ID] = struct{}{}
		}
	}
	return nil
}

// validateProvenancePaths checks that each step's provenance.path
// (if declared) is relative, canonical, and lies within a declared output.
// A whole-workdir output (path absent) contains any provenance file.
func validateProvenancePaths(p *Lane) error {
	for _, s := range p.Steps {
		if s.Provenance == nil {
			continue
		}
		provPath := s.Provenance.Path
		if err := provPath.Validate(); err != nil {
			return fmt.Errorf("step %q: provenance.path %q: %w", s.ID, provPath, err)
		}
		found := false
		for _, out := range s.Outputs {
			if out.Path == nil { // whole workdir contains everything
				found = true
				break
			}
			prefix := out.Path.String() + "/"
			if provPath == *out.Path || provPath.HasPrefix(prefix) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("step %q: provenance.path %q is not within any declared output",
				s.ID, provPath)
		}
	}
	return nil
}

// validateMountDisjointness checks that input mounts within the same step
// do not nest. Two mounts a and b conflict iff a == b, or a is a path
// prefix of b, or b is a path prefix of a. Workdir is not a mount and
// is excluded from this check.
//
// When a step legitimately needs multiple sources to appear at related
// container paths (e.g. /work + /work/node_modules), the user must compose
// them in a separate pack step that produces a single image output, then
// mount that image at the desired root. This keeps mount topology trivial.
func validateMountDisjointness(l *Lane) error {
	for _, s := range l.Steps {
		var mounts []primitive.AbsPath
		for in := range l.Inputs(s.ID) {
			mounts = append(mounts, in.Mount)
		}
		for i := range mounts {
			for j := i + 1; j < len(mounts); j++ {
				if mountsConflict(mounts[i], mounts[j]) {
					return fmt.Errorf(
						"step %q: input mounts %q and %q overlap; compose them in a pack step",
						s.ID, mounts[i], mounts[j])
				}
			}
		}
	}
	return nil
}

// mountsConflict reports whether two absolute container paths overlap
// in a way that would make their bind mounts nested.
func mountsConflict(a, b primitive.AbsPath) bool {
	ca := a.Clean()
	cb := b.Clean()
	if ca == cb {
		return true
	}
	return isPathPrefix(ca, cb) || isPathPrefix(cb, ca)
}

// isPathPrefix reports whether prefix is a strict path-component prefix
// of full. "/a" is a prefix of "/a/b" but not of "/abc".
func isPathPrefix(prefix, full string) bool {
	if !strings.HasPrefix(full, prefix) {
		return false
	}
	if len(full) == len(prefix) {
		return false // identical, not a strict prefix
	}
	// "/" is a prefix of everything -- the separator is already there.
	if prefix == "/" {
		return true
	}
	return full[len(prefix)] == '/'
}

// peerSite is one declared peer and the place in the lane that declares it.
type peerSite struct {
	peer  endpoint.Endpoint
	where string
}

// peerSites returns every peer the lane declares, those of its steps and those
// of its deploy captures, in declaration order.
func peerSites(p *Lane) []peerSite {
	var sites []peerSite
	for _, s := range p.Steps {
		for _, peer := range s.Peers {
			sites = append(sites, peerSite{peer: peer, where: fmt.Sprintf("step %q peer", s.ID)})
		}
		if s.Deploy == nil {
			continue
		}
		for _, c := range s.Deploy.Captures() {
			for _, peer := range c.Peers {
				sites = append(sites, peerSite{peer: peer, where: fmt.Sprintf("step %q capture %q peer", s.ID, c.ID)})
			}
		}
	}
	return sites
}

// validatePeerAnchors enforces that no two peers of the lane, of a step or of a
// deploy capture, declare the same network endpoint (host:port) with different
// trust anchors. Declaring one endpoint with the same anchor several times is
// allowed; declaring it with differing anchors is a contradiction the lane
// cannot satisfy. The endpoint key is host:port alone (peer.Host already
// carries the optional port), so two peers of different protocols on the same
// host:port are treated as a conflict -- the strictest rule, matching the
// runtime dedup posture.
//
// The anchor is reduced to a canonical string. For TLS trust the mode plus
// the certificate body; for SSH the sorted
// set of "keytype key" entries, so known_hosts order is irrelevant. The peers
// are iterated in declaration order; the first conflicting endpoint yields a
// deterministic error.
func validatePeerAnchors(p *Lane) error {
	seen := map[endpoint.Authority]canonicalAnchor{} // host:port -> canonical anchor
	for _, site := range peerSites(p) {
		auth := site.peer.Addr().Authority()
		anchor := peerAnchor(site.peer)
		if prev, ok := seen[auth]; ok {
			if prev != anchor {
				return fmt.Errorf(
					"peer endpoint %q declared with conflicting trust anchors", auth)
			}
			continue
		}
		seen[auth] = anchor
	}
	return nil
}

// validateDefaultPorts refuses an address strike dials that spells out the
// default port of its protocol: a keyless endpoint, 443 for https, and a step
// or deploy capture peer, 443 for https and 22 for ssh. Peers are keyed by
// host:port as written, so one endpoint has one spelling, and two spellings
// of one endpoint cannot slip past the anchor comparison. An issuer is not
// held to it: strike dials none, and each is an identifier compared byte for
// byte with the one its identity provider writes.
func validateDefaultPorts(p *Lane) error {
	k := p.Keyless.Endpoints
	if err := checkDefaultPort(k.Fulcio.Address, 443, "keyless fulcio url"); err != nil {
		return err
	}
	if err := checkDefaultPort(k.Rekor.Address, 443, "keyless rekor url"); err != nil {
		return err
	}
	if err := checkDefaultPort(k.TSA.Address, 443, "keyless tsa url"); err != nil {
		return err
	}
	for _, site := range peerSites(p) {
		def := primitive.Port(443)
		if _, ssh := site.peer.(endpoint.SSH); ssh {
			def = 22
		}
		if err := checkDefaultPort(site.peer.Addr(), def, site.where); err != nil {
			return err
		}
	}
	return nil
}

// canonicalAnchor is the reduced equality token for a peer's trust anchor:
// two peers on one endpoint are compatible iff their tokens are equal.
type canonicalAnchor string

// peerAnchor returns the canonical anchor for a peer's trust configuration. The
// protocol discriminator is part of the token, so an HTTPS and an SSH anchor on
// one endpoint never compare equal (C-1).
func peerAnchor(peer endpoint.Endpoint) canonicalAnchor {
	switch x := peer.(type) {
	case endpoint.TLS:
		return canonicalAnchor("https/" + string(x.Trust.Mode) + "/" + x.Trust.Cert.String())
	case endpoint.SSH:
		entries := make([]string, len(x.KnownHosts))
		for i, kh := range x.KnownHosts {
			entries[i] = kh.KnownHostsLine()
		}
		sort.Strings(entries)
		return canonicalAnchor("ssh/" + strings.Join(entries, "\n"))
	default:
		return "unknown"
	}
}

// validateBaseSBOMTrustAnchor rejects a lane that declares baseSbomSigners
// without a keyless trust root to anchor base-SBOM verification.
func validateBaseSBOMTrustAnchor(p *Lane) error {
	if len(p.BaseSBOMSigners) == 0 {
		return nil
	}
	if p.Keyless.TrustRoot == nil && p.Keyless.TrustRootRef == "" {
		return fmt.Errorf(
			"lane declares baseSbomSigners but no keyless trust root (trustRoot or trustRootRef); " +
				"base-SBOM verification has no anchor")
	}
	return nil
}

// ValidatePaths rejects unsafe paths in outputs and pack dests.
// Defense-in-depth -- os.Root enforces at runtime, but rejecting early
// produces better error messages.
//
// outputs[].path and pack.files[].dest are container-internal paths
// (e.g., /src/node_modules, /usr/bin/strike). They must be absolute
// and canonical (no ".." components).
func ValidatePaths(p *Lane) error {
	for _, s := range p.Steps {
		if err := validateStepPaths(s); err != nil {
			return err
		}
	}
	return nil
}

// validateStepPaths checks one step's output, pack-dest, and workdir paths.
func validateStepPaths(s Step) error {
	if len(s.Outputs) > 0 && s.Workdir == nil {
		return fmt.Errorf("step %q: declares outputs but no workdir", s.ID)
	}
	if err := validateOutputPaths(s); err != nil {
		return err
	}
	if s.Pack != nil {
		for _, f := range s.Pack.Files {
			if err := f.Dest.Validate(); err != nil {
				return fmt.Errorf("step %q: pack dest %q: %w", s.ID, f.Dest, err)
			}
		}
	}
	if s.Workdir != nil {
		if err := s.Workdir.Validate(); err != nil {
			return fmt.Errorf("step %q: workdir %q: %w", s.ID, *s.Workdir, err)
		}
	}
	return nil
}

// validateOutputPaths validates the path of each file or directory output,
// when present.
func validateOutputPaths(s Step) error {
	for _, out := range s.Outputs {
		if out.Path != nil {
			if err := out.Path.Validate(); err != nil {
				return fmt.Errorf("step %q: output path %q: %w", s.ID, *out.Path, err)
			}
		}
	}
	return nil
}

// validateStepKindDisjointness enforces that each step declares exactly one
// of image, imageFromStep, pack, or deploy: the four ways a step's container
// content is determined are mutually exclusive.
func validateStepKindDisjointness(p *Lane) error {
	for _, s := range p.Steps {
		count := 0
		if s.Image != nil {
			count++
		}
		if s.ImageFromStep != nil {
			count++
		}
		if s.Pack != nil {
			count++
		}
		if s.Deploy != nil {
			count++
		}
		if count != 1 {
			return fmt.Errorf(
				"step %q: exactly one of image, imageFromStep, pack, or deploy required", s.ID)
		}
	}
	return nil
}

// validateDeployPresence enforces ADR-039 D1: a lane must contain at
// least one deploy step. A lane that produces artifacts but deploys
// nowhere has no attestation to produce; publishing those artifacts
// (a registry push) is itself a deploy step.
func validateDeployPresence(p *Lane) error {
	for _, s := range p.Steps {
		if s.Deploy != nil {
			return nil
		}
	}
	return fmt.Errorf("lane %q: no deploy step; a lane must declare at least one deploy step", p.Name)
}

// validateDeployImplemented rejects a deploy declaration that has no execution
// path. The kubernetes method is a control-plane act against the cluster API
// (ADR-054); its container-based implementation was removed and the replacement
// is not built. An ssh peer of a capture has no path either: the capture
// container gets no route to the SSH front (ADR-033, ADR-051). Rejecting here
// rather than at run time means the author learns it from `strike validate`,
// and both keep their schema arm so that an implementation reuses it unchanged.
func validateDeployImplemented(p *Lane) error {
	for _, s := range p.Steps {
		if s.Deploy == nil {
			continue
		}
		if _, ok := s.Deploy.Method.(DeployKubernetes); ok {
			return fmt.Errorf(
				"step %q: kubernetes deploy method is not yet implemented", s.ID)
		}
		for _, c := range s.Deploy.Captures() {
			for _, peer := range c.Peers {
				if _, ok := peer.(endpoint.SSH); ok {
					return fmt.Errorf(
						"step %q capture %q peer %q: ssh peers of a capture are not yet implemented",
						s.ID, c.ID, peer.Addr().Authority())
				}
			}
		}
	}
	return nil
}

// validateResolver enforces the two constraints on the declared DoT resolver
// that the schema cannot express. The IP must be a canonical address literal:
// the resolver is the lane's own resolution authority and cannot resolve a
// name to reach itself, and the CUE alphabet admits a few hostnames by
// coincidence. The ADN must not be an address literal: RFC 8310 section 3
// excludes IP addresses as server identifiers, so an address in that field
// would name a credential nothing can present.
//
// Defense-in-depth, analogous to ValidatePaths: this runs in the
// validate-lane phase (before build), so `strike validate` and `strike run`
// fail identically on the same invalid input. The IP parse is the same
// DialTarget projection the dialer uses, so the check and the use cannot
// diverge.
func validateResolver(p *Lane) error {
	if p.Resolver.ADN == "" {
		return fmt.Errorf("resolver: adn required")
	}
	if _, err := netip.ParseAddr(p.Resolver.ADN.String()); err == nil {
		return fmt.Errorf(
			"resolver adn %q is an address literal; the adn is the "+
				"authentication domain name the certificate is verified "+
				"against, and RFC 8310 section 3 excludes addresses from "+
				"that role -- put the address in ip",
			p.Resolver.ADN)
	}
	if _, err := p.Resolver.DialTarget(); err != nil {
		return err
	}
	return nil
}

// validateTrustAnchors reconciles every declared anchor with its mode
// (ADR-056 D7). The mode is a claim about the certificate; a claim the
// certificate does not support is a hard failure here rather than a dial-time
// surprise. Every declaration site is walked, so a lane cannot carry an anchor
// that only some code path would have rejected.
func validateTrustAnchors(p *Lane) error {
	sites := []struct {
		anchor endpoint.Certificate
		where  string
	}{
		{anchor: p.Resolver.Trust, where: "resolver"},
		{anchor: p.OIDC.Trust, where: "oidc"},
		{anchor: p.Keyless.Endpoints.Fulcio.Trust, where: "keyless fulcio"},
		{anchor: p.Keyless.Endpoints.Rekor.Trust, where: "keyless rekor"},
		{anchor: p.Keyless.Endpoints.TSA.Trust, where: "keyless tsa"},
	}
	for _, site := range peerSites(p) {
		tls, ok := site.peer.(endpoint.TLS)
		if !ok {
			continue
		}
		sites = append(sites, struct {
			anchor endpoint.Certificate
			where  string
		}{anchor: tls.Trust, where: fmt.Sprintf("%s %q", site.where, tls.Address.Authority())})
	}
	for _, s := range p.Steps {
		if s.Deploy == nil {
			continue
		}
		reg, ok := s.Deploy.Method.(DeployRegistry)
		if !ok {
			continue
		}
		sites = append(sites, struct {
			anchor endpoint.Certificate
			where  string
		}{anchor: reg.Target.Trust, where: fmt.Sprintf("step %q registry target", s.ID)})
	}
	for i, r := range p.Registries {
		sites = append(sites, struct {
			anchor endpoint.Certificate
			where  string
		}{anchor: r.Registry.Trust, where: fmt.Sprintf("registries[%d].registry %q", i, r.Registry.Address.Authority())})
		for j, st := range r.Storages {
			sites = append(sites, struct {
				anchor endpoint.Certificate
				where  string
			}{anchor: st.Trust, where: fmt.Sprintf("registries[%d].storages[%d] %q", i, j, st.Address.Authority())})
		}
	}
	for _, site := range sites {
		if err := checkTrustAnchor(site.anchor, site.where); err != nil {
			return err
		}
	}
	return nil
}

// checkTrustAnchor decodes one anchor and, in rootca mode, checks the three
// properties a root must have. The checks are ordered so each negative reports
// the property it actually violates: a CA:FALSE certificate would otherwise
// fail the signature check first, on a constraint violation rather than on the
// constraint itself. In leaf mode a parseable certificate is enough here: the
// validity window, the name and the key usage are checked at dial time, where
// the clock and the dialed name are known, and the presented leaf must equal
// the anchor byte for byte (ADR-056, amendment 2026-12-13).
func checkTrustAnchor(c endpoint.Certificate, where string) error {
	cert, err := c.Parse()
	if err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if c.Mode != endpoint.CertificateModeRootca {
		return nil
	}
	if !cert.IsCA {
		return fmt.Errorf(
			"%s: rootca anchor is not a CA certificate (basicConstraints CA:FALSE)", where)
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return fmt.Errorf(
			"%s: rootca anchor is not self-signed: issuer and subject differ", where)
	}
	if sigErr := cert.CheckSignature(
		cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); sigErr != nil {
		return fmt.Errorf(
			"%s: rootca anchor signature does not verify under its own key: %w", where, sigErr)
	}
	return nil
}

// validateHostKeys decodes every declared SSH host key and checks the type its
// blob carries against its keyType (ADR-038, amendment 2026-12-20), as
// validateTrustAnchors decodes every TLS anchor. It then checks that the lane
// admits a host key algorithm for the declared keys of the peer (ADR-062 D6):
// without one, no handshake with the peer can succeed. The walk covers the steps
// alone: validateDeployImplemented has refused an ssh peer of a capture.
func validateHostKeys(p *Lane) error {
	admitted := p.Algorithm.Policy().SSHHostKey
	for _, s := range p.Steps {
		for _, peer := range s.Peers {
			sp, ok := peer.(endpoint.SSH)
			if !ok {
				continue
			}
			types := make([]endpoint.HostKeyType, len(sp.KnownHosts))
			for i, kh := range sp.KnownHosts {
				if _, err := kh.Parse(); err != nil {
					return fmt.Errorf("step %q peer %q knownHosts[%d]: %w", s.ID, sp.Address.Authority(), i, err)
				}
				types[i] = kh.KeyType
			}
			if len(endpoint.SSHSignatureAlgorithmsOf(admitted, types...)) == 0 {
				return fmt.Errorf("step %q peer %q: algorithm.ssh.hostKey admits no algorithm for its declared host keys", s.ID, sp.Address.Authority())
			}
		}
	}
	return nil
}
