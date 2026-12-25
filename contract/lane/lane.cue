// strike lane schema -- target design
//
// Three step types, one supply chain:
//   run:    execute a command in a container, produce typed artifacts
//   pack:   assemble an OCI image from artifacts (no container, no RUN)
//   deploy: apply artifacts to a target, produce state recording

package lane

import (
	"struct"

	"github.com/istr/strike/contract/endpoint"
	"github.com/istr/strike/contract/primitive"
	"github.com/istr/strike/contract/provenance"
)

@go(lane) // generated go package name

// ---------------------------------------------------------------------------
// Top-level lane
// ---------------------------------------------------------------------------

#Lane: {
	@go(Lane)
	name: string & !="" @go(Name)
	// Stable identifier assigned at authoring time. Used by external
	// verifiers to pair attestations against the same lane across runs.
	// Distinct from `name`, which is human-display.
	id: primitive.#Identifier @go(ID)
	secrets?: {
		[primitive.#Identifier]: #SecretSource
	} & struct.MinFields(1) @go(Secrets,type=map["github.com/istr/strike/contract/primitive".Identifier]SecretSource)
	steps:    [#Step, ...#Step] @go(Steps)
	resolver: endpoint.#DoT     @go(Resolver)
	oidc:     #OIDCConfig       @go(OIDC)
	// Keyless signing+verification config (ADR-040 3b, ADR-041). `endpoints`
	// is required: every deploy attestation is produced through Fulcio, Rekor
	// v2, and the TSA, fail-closed. `trustRoot` (inline replica) XOR
	// `trustRootRef` (OCI digest) supplies the verification anchor; at most
	// one, and -- forward-constraint for verify -- absence here means the
	// anchor MUST come from --trust-root-ref, with NO implicit default.
	keyless:          #Keyless                      @go(Keyless)
	baseSbomSigners?: [#SBOMSigner, ...#SBOMSigner] @go(BaseSBOMSigners,optional=nillable)
	// registries declares every registry the controller reads from inside a
	// lane run, each with the storage hosts it redirects blob reads to. A
	// deploy target's host counts as declared and is not repeated here.
	registries?: [#Registry, ...#Registry] @go(Registries)
	// algorithm narrows the SSH and TLS algorithms of every connection of the
	// lane, once for all of them (ADR-062 D5). Absent, every algorithm strike
	// admits is admitted.
	algorithm?: endpoint.#Algorithm & struct.MinFields(1) @go(Algorithm,type=*"github.com/istr/strike/contract/endpoint".Algorithm)
	// timeout is the step timeout of the lane: a step that declares none runs
	// under it.
	timeout: *"10m" | primitive.#Duration @go(Timeout,type="github.com/istr/strike/contract/primitive".Duration)
}

// Registry is a registry the controller reads from inside a lane run: the
// registry endpoint and the storage endpoints it redirects blob reads to, each
// in the endpoint.#ServerTLS shape with its own server-trust anchor (ADR-029
// amendment 2026-11-06). A storage is reached only as the redirect target of a
// blob read of its own registry and is never the registry of a reference. The
// anchors bound where a run resolves and dials; integrity stays with the
// digest pin (ADR-030 amendment 2026-11-06).
#Registry: {
	@go(Registry)
	registry:  endpoint.#ServerTLS                           @go(Registry)
	storages?: [endpoint.#ServerTLS, ...endpoint.#ServerTLS] @go(Storages)
}

// OIDCConfig declares the lane-wide keyless signing identity (ADR-040 D5).
// Required: a lane that cannot be attested with a verifiable signature is
// not a valid strike lane (mirrors ADR-039 D1 for the signing layer). The
// IdP is a declared peer; trust pins its endpoints with the same
// endpoint.#Certificate anchor endpoint.#TLS.trust carries. validate/dag check
// declaration only and never contact the IdP; the live keyless flow runs at
// the sign step of run. extensions pins the Fulcio extensions of the
// certificate the builder's identity is checked on (ADR-057 D2); token names
// the lane.secrets entry that delivers the builder's identity token to the
// deploy, and no step may reference it (ADR-058 D4).
#OIDCConfig: {
	@go(OIDCConfig)

	issuer:     endpoint.#URL                           @go(Issuer,type="github.com/istr/strike/contract/endpoint".Address) // iss / issuer-url; config only, no IdP contact at validate/dag
	audience:   string & !=""                           @go(Audience)                                                       // aud
	identity:   primitive.#StringOrURI                  @go(Identity)                                                       // expected SAN subject Fulcio writes into the cert
	extensions: #FulcioExtensions & struct.MinFields(1) @go(Extensions,type=FulcioExtensions)                               // sourceRepositoryRef or sourceRepositoryDigest required
	token:      primitive.#Identifier                   @go(Token)                                                          // lane.secrets key of the builder token
	trust:      endpoint.#Certificate                   @go(Trust,type="github.com/istr/strike/contract/endpoint".Certificate)
}

// FulcioExtensions pins source facts of a Fulcio certificate (ADR-057 D2):
// each declared field must equal the certificate's extension of that name
// verbatim, and an omitted field is not checked. The OIDs are Fulcio's
// 1.3.6.1.4.1.57264.1.N, each value a DER UTF8String.
#FulcioExtensions: {
	@go(FulcioExtensions)

	sourceRepositoryURI?:    primitive.#URIReference      @go(SourceRepositoryURI,optional=nillable)    // .12
	sourceRepositoryDigest?: primitive.#GitCommit         @go(SourceRepositoryDigest,optional=nillable) // .13
	sourceRepositoryRef?:    primitive.#GitRef            @go(SourceRepositoryRef,optional=nillable)    // .14
	buildConfigURI?:         primitive.#URIReference      @go(BuildConfigURI,optional=nillable)         // .18
	runnerEnvironment?:      primitive.#RunnerEnvironment @go(RunnerEnvironment,optional=nillable)      // .11
}

// KeylessEndpoints declares the sigstore services the keyless chain dials
// (ADR-040 D2/3b): Fulcio (CA), Rekor v2 (transparency log), and an RFC3161
// TSA (Rekor v2 has no integrated timestamp; trusted time is the RFC3161
// token). Every endpoint is HTTPS-only with a mandatory declared trust
// anchor (endpoint.#HTTPS). URLs are bases; the clients append the fixed
// well-known API paths.
#KeylessEndpoints: {
	@go(KeylessEndpoints)

	fulcio: endpoint.#HTTPS @go(Fulcio)
	rekor:  endpoint.#HTTPS @go(Rekor)
	tsa:    endpoint.#HTTPS @go(TSA)
}

// Keyless wraps the endpoint set with at most one trust-root source.
// trustRoot and trustRootRef are mutually exclusive and both optional (anchor
// then supplied at verify, no implicit default). gengotypes collapses a CUE
// disjunction to its base struct, so the mutual exclusion is enforced below
// CUE, in unmarshalKeyless; `cue export` still carries both fields, so a
// cross-language consumer keeps the XOR. Resolution of the source to a usable
// trust root is late-bound at verify time; this only carries the parsed form.
#Keyless: close({
	endpoints:     #KeylessEndpoints   @go(Endpoints)
	trustRoot?:    #TrustedRootReplica @go(TrustRoot,optional=nillable)
	trustRootRef?: primitive.#ImageRef @go(TrustRootRef)
})

// SBOMSigner is a trusted signer of a base-image SBOM (ADR-040 D1, option ii).
// A base SBOM referrer is lifted to the sealed layer only if its sigstore
// signature verifies against one of the lane's declared signers: the Fulcio
// certificate's OIDC issuer equals issuer, its SAN equals identity, and every
// extension it pins matches. The extensions block is optional, and no pin
// is required: it admits a provider's SBOMs rather than binding one build.
// Declaring a provider once covers every base SBOM that provider signs -- no
// per-SBOM digest pinning. The list is optional: a lane whose bases are fully
// catalogable in-process needs none. Fail-closed: a base SBOM matching no
// declared signer is rejected,
// never silently included. The sigstore trust root (Fulcio / Rekor / CT) is a
// verification-time parameter, not declared here.
#SBOMSigner: {
	@go(SBOMSigner)

	issuer:      endpoint.#URL                           @go(Issuer,type="github.com/istr/strike/contract/endpoint".Address) // expected Fulcio cert OIDC issuer
	identity:    primitive.#StringOrURI                  @go(Identity)                                                       // expected cert SAN (exact match)
	extensions?: #FulcioExtensions & struct.MinFields(1) @go(Extensions,type=*FulcioExtensions)                              // optional extension pins
}

// ---------------------------------------------------------------------------
// Step -- the union type
// ---------------------------------------------------------------------------

#Step: {
	@go(Step)
	id:             primitive.#Identifier @go(ID)
	image?:         primitive.#ImageRef   @go(Image,optional=nillable)
	imageFromStep?: primitive.#Identifier @go(ImageFromStep,optional=nillable)
	args?:          [string, ...string]   @go(Args)
	env?: {
		[string]: string & !=""
	} & struct.MinFields(1) @go(Env,type=map[string]string)
	inputs?:  [#InputRef, ...#InputRef]     @go(Inputs)
	outputs?: [#FileOutput, ...#FileOutput] @go(Outputs)
	secrets?: [#SecretRef, ...#SecretRef]   @go(Secrets)
	workdir?: primitive.#AbsPath            @go(Workdir,optional=nillable)
	// peers are the step's container-egress trust contracts (ADR-029): each
	// declares a destination the step container may reach during execution,
	// with the trust anchor strike uses to verify that destination's identity.
	// The container reaches its declared peers alone, and only through strike.
	// An HTTPS peer is reached through the per-step TLS mediator (ADR-028). An
	// SSH peer is reached through the SSH front, which ends the container's
	// connection and admits git commands alone; strike opens its own connection
	// to the peer, checks it against the declared host keys and authenticates
	// with the host's ssh-agent, so no key and no agent socket reaches the
	// container (ADR-038). There is no OCI peer: the step's own image is pulled
	// controller-side and verified against its pinned digest, and a container
	// that itself performs registry operations declares the registry as an
	// HTTPS peer (ADR-029). An absent list yields an empty-allowlist capsule
	// that permits no egress (ADR-033). The deploy attestation records the
	// declared peers and the peers strike observed.
	peers?: [endpoint.#Endpoint, ...endpoint.#Endpoint] @go(Peers)
	// forceRun: when true, strike bypasses the cache check
	// and runs the step unconditionally. The explicit escape
	// hatch for intentionally non-deterministic steps such as
	// `git clone` from a moving branch or `npm install` of a
	// `latest` tag. Strike does not auto-detect
	// non-determinism; lane authors declare it.
	forceRun:    *false | bool       @go(ForceRun)
	timeout?:    primitive.#Duration @go(Timeout,optional=nillable)
	pack?:       #PackSpec           @go(Pack,optional=nillable)
	deploy?:     #DeploySpec         @go(Deploy,optional=nillable)
	provenance?: #ProvenanceSpec     @go(Provenance,optional=nillable)
	// constraint: exactly one of image, imageFromStep, pack, or deploy -- validated in Go

	// A deploy step and a pack step start no container of their own; the
	// control plane carries out both (ADR-051 D1). A field that only a step
	// container reads is rejected on them, whatever its value, with the reason
	// at the field; the default of forceRun stays accepted. Without outputs a
	// deploy step stays a DAG leaf (ADR-039 D2); the complementary leaf-edge
	// rejection lives in lane.Build (validateDeployLeaves). A pack step's only
	// output is the image it assembles, so the step declares no output field of
	// its own (ADR-046). Both forms are transparent to `cue exp gengotypes`.
	if deploy != _|_ {
		workdir?: error("a deploy step starts no container; only a step container reads this field")
		args?:    error("a deploy step starts no container; only a step container reads this field")
		env?:     error("a deploy step starts no container; only a step container reads this field")
		inputs?:  error("a deploy step starts no container; only a step container reads this field")
		outputs?: error("a deploy step starts no container; only a step container reads this field")
		secrets?: error("a deploy step starts no container; only a step container reads this field")
		peers?:   error("a deploy step starts no container; only a step container reads this field")
		forceRun: false | error("a deploy step starts no container; only a step container reads this field")
	}

	if pack != _|_ {
		workdir?: error("a pack step starts no container; only a step container reads this field")
		args?:    error("a pack step starts no container; only a step container reads this field")
		env?:     error("a pack step starts no container; only a step container reads this field")
		inputs?:  error("a pack step starts no container; only a step container reads this field")
		outputs?: error("a pack step starts no container; only a step container reads this field")
		secrets?: error("a pack step starts no container; only a step container reads this field")
		peers?:   error("a pack step starts no container; only a step container reads this field")
	}
}

// ---------------------------------------------------------------------------
// Artifact references
// ---------------------------------------------------------------------------

// ArtifactRef names one region of the deployed payload in the deploy
// artifacts map (ADR-051 D9): the producing step's whole image when output is
// absent (the image is addressed by step, never by an output name, ADR-046),
// or the step's named file or directory output. For a registry deploy exactly
// one entry is the image arm -- the pushed subject the signature covers --
// and the file and directory entries are SBOM subjects only, cataloged but
// not pushed.
#ArtifactRef: {
	@go(ArtifactRef)
	step:    primitive.#Identifier @go(Step)
	output?: primitive.#Identifier @go(Output,optional=nillable)
}

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

// A reference to a named output of a step earlier in this lane.
#OutputRef: {
	@go(OutputRef)
	step:   primitive.#Identifier @go(Step)
	output: primitive.#Identifier @go(Output)
}

#InputRef: {
	@go(InputRef)

	from:     #OutputRef         @go(From)
	subpath?: primitive.#RelPath @go(Subpath,optional=nillable) // path within producer output; nil mounts whole output
	mount:    primitive.#AbsPath @go(Mount)
	digest?:  primitive.#Digest  @go(Digest,optional=nillable)
}

// ---------------------------------------------------------------------------
// Output types
// ---------------------------------------------------------------------------

// FileOutput is a named file or directory output (plural outputs), referenced
// by inputs.from and pack.files.from as {step, output}.
#FileOutput: {
	@go(FileOutput)
	id:   primitive.#Identifier       @go(ID)
	type: primitive.#FileArtifactType @go(Type)
	// path is relative to the step workdir (the single writable volume).
	// Absent means the whole workdir is the artifact; a value selects a
	// subpath within it. An absolute path is a type error: outputs are
	// projections of the workdir, never of the read-only base image.
	path?: primitive.#RelPath @go(Path,optional=nillable)
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

#SecretSource: =~"^(env|file)://.+"

#SecretRef: {
	@go(SecretRef)
	name: primitive.#Identifier @go(Name)
	env:  string & !=""         @go(Env)
}

// ---------------------------------------------------------------------------
// Pack -- deterministic OCI image assembly
// ---------------------------------------------------------------------------

#PackSpec: {
	@go(PackSpec)
	base:    primitive.#ImageRef                @go(Base)
	files?:  [#PackFile, ...#PackFile]          @go(Files)
	config?: #ImageConfig & struct.MinFields(1) @go(Config,type=*ImageConfig)
	annotations?: {
		[string]: string & !=""
	} & struct.MinFields(1) @go(Annotations,type=map[string]string)
}

#PackFile: {
	@go(PackFile)
	from: #OutputRef         @go(From)
	dest: primitive.#AbsPath @go(Dest)
	mode: *0o755 | int       @go(Mode)
	uid?: int                @go(UID,optional=nillable)
	gid?: int                @go(GID,optional=nillable)
}

#ImageConfig: {
	@go(ImageConfig)
	env?: {
		[string]: string & !=""
	} & struct.MinFields(1) @go(Env,type=map[string]string)
	entrypoint?: [string, ...string] @go(Entrypoint)
	cmd?:        [string, ...string] @go(Cmd)
	workdir?:    primitive.#AbsPath  @go(Workdir,optional=nillable)
	user?:       primitive.#UserSpec @go(User,optional=nillable)
	labels?: {
		[string]: string & !=""
	} & struct.MinFields(1) @go(Labels,type=map[string]string)
}

// ---------------------------------------------------------------------------
// Deploy -- apply to target, optional state recording
// ---------------------------------------------------------------------------

#DeploySpec: {
	@go(DeploySpec)
	method: #DeployMethod @go(Method)
	// artifacts is the SBOM decomposition of the deployed payload: a map
	// from artifact name to the region it names (ADR-051 D9). Naming a
	// region includes it in the SBOM set; omitting it excludes it.
	artifacts?: {
		[primitive.#Identifier]: #ArtifactRef
	} & struct.MinFields(1) @go(Artifacts,type=map["github.com/istr/strike/contract/primitive".Identifier]ArtifactRef)
	recording?: #StateRecording & struct.MinFields(1) @go(Recording,type=*StateRecording)
}

#DeployMethod: (#DeployKubernetes | #DeployRegistry) @go(-)

// #DeployMethodType is the deploy method discriminator vocabulary.
#DeployMethodType: "kubernetes" | "registry"

// #DeployKubernetes carries its discriminator and nothing else. The method is
// a control-plane act against the cluster API (ADR-054); the fields of the
// removed container implementation described a kubectl runner, a host-side
// credential file and a set of kubectl subcommands, none of which the rebuilt
// method takes. A lane that declares this method is rejected at validation
// until the method exists.
#DeployKubernetes: {
	@go(DeployKubernetes)
	type!: "kubernetes" @go(Type,type=DeployMethodType)
}

#DeployRegistry: {
	@go(DeployRegistry)
	type!: "registry" @go(Type,type=DeployMethodType)
	// reproducedBy names a second pack step whose image must be
	// byte-identical to the image of this deploy's image arm (ADR-009). The
	// control plane compares the two manifest digests it computed as the
	// first act of the deploy and fails the deploy, before any capture, push
	// or signature, when they differ. The named step is a predecessor of
	// this deploy and, like the image arm, is produced in every run and
	// never restored from cache. The field precedes target so the generated
	// struct does not end in a pointer, which fieldalignment reports.
	reproducedBy?: primitive.#Identifier @go(ReproducedBy,optional=nillable)
	// target is the push destination the control plane writes the resolved
	// artifacts image to (ADR-051 D4/D6).
	target: #DeployRegistryTarget @go(Target)
}

// DeployRegistryTarget is the registry push destination: the https authority
// and server-trust anchor of the target registry, the repository name the
// payload is written under (ADR-051 D6), and the client credential the push
// authenticates with, declared beside the anchor (ADR-058 D1). The field set
// restates the endpoint.#TLS wire shape (type, host, trust) rather than
// embedding it: gengotypes emits @go type overrides verbatim and #TLS carries
// bare same-package overrides (type=Address, type=Trust), so an embedded
// cross-package definition would emit unqualified type names into this
// package; the restatement carries package-qualified overrides and produces
// the identical wire shape and the identical flat Go struct. name is the OCI
// distribution-spec repository name -- no tag, no digest: the pushed digest is
// the result of the push, bound afterward in the attestation.
#DeployRegistryTarget: {
	@go(DeployRegistryTarget)
	type!: "https" @go(Type,type="github.com/istr/strike/contract/endpoint".CarriageType)
	// host (left of @go) is the packed-authority wire grammar; the Go side is
	// the Address concept in name and type; see endpoint.#TLS.host.
	host:  endpoint.#Authority   @go(Address,type="github.com/istr/strike/contract/endpoint".Address)
	trust: endpoint.#Certificate @go(Trust,type="github.com/istr/strike/contract/endpoint".Certificate)
	name:  primitive.#OCIName    @go(Name)
	// credential is the client identity of the push, declared beside the
	// server-trust anchor and never inside it (ADR-007, ADR-058 D1).
	credential: #RegistryCredential @go(Credential)
}

// #CredentialType is the registry credential discriminator vocabulary.
#CredentialType: "bearer"

// RegistryCredential: the registry validates the token itself and strike
// presents it as the bearer; no token realm is dialed (ADR-058 D2). token
// names the lane.secrets entry that delivers it; no step references it, and
// it is not the oidc token.
#RegistryCredential: {
	@go(RegistryCredential)
	type!: "bearer"              @go(Type,type=CredentialType)
	token: primitive.#Identifier @go(Token)
}

// ---------------------------------------------------------------------------
// State recording: pre/post captures are the input to the recording
// operation. The output carries two digests (preStateDigest,
// postStateDigest). No detection, no drift policy -- see ADR-016.
// ---------------------------------------------------------------------------

#StateRecording: {
	@go(StateRecording)
	preState?:  #CaptureSet @go(PreState,optional=nillable)
	postState?: #CaptureSet @go(PostState,optional=nillable)
}

#CaptureSet: {
	@go(CaptureSet)

	// required means the capture must run successfully for the recording to be
	// valid -- execution success, not a drift reaction. strike takes no action
	// on state differences (ADR-016); do not add policy fields here.
	required: *true | bool            @go(Required)
	captures: [#Capture, ...#Capture] @go(Captures)
}

#Capture: {
	@go(Capture)
	id:      primitive.#Identifier @go(ID)
	image:   primitive.#ImageRef   @go(Image)
	command: [string, ...string]   @go(Command)
	// peers bound the capture container's egress as #Step.peers bounds a
	// step's (ADR-029, ADR-033). They are https peers alone: strike refuses
	// an ssh peer when it validates the lane, because a capture has no route
	// to the SSH front (ADR-051 D5).
	peers?:  [endpoint.#Endpoint, ...endpoint.#Endpoint] @go(Peers)
	mounts?: [#CaptureMount, ...#CaptureMount]           @go(Mounts)
}

#CaptureMount: {
	@go(CaptureMount)

	// source is an engine mount source -- the produced image or named
	// storage the engine resolves -- not a host path. target is the
	// absolute mount point inside the capture container.
	source: string & !=""      @go(Source)
	target: primitive.#AbsPath @go(Target)
}

// ---------------------------------------------------------------------------
// Provenance declaration
// ---------------------------------------------------------------------------

// ProvenanceSpec declares that a step produces a source-provenance
// record at a specific path inside its container, in a specific format.
// After step exit, strike reads the file, validates against the schema
// for the declared type, and stores the resulting record in lane state.
//
// path is the provenance file, relative to the step workdir.
#ProvenanceSpec: {
	@go(ProvenanceSpec)
	type: provenance.#SourceType
	// path is the provenance file, relative to the step workdir.
	path: primitive.#RelPath @go(Path)
}
