// Cross-validation test vector schema.
//
// This schema defines the format for self-contained test vectors
// that verify identical behavior across implementations (Go, Rust).
// Each vector file states the inputs and the expected outputs of one
// case; a block the case leaves empty is absent.
//
// The schema is embedded in the binary: internal/schema builds a crossval
// root from the embedded contract FS.
//
// The cross-implementation harness these vectors exist for is only
// partial and still to come: the vectors are schema-validated and run
// through the Go implementation, but no second implementation exists
// yet, so the cross-implementation comparison is unbuilt.

package crossval

import (
	"struct"

	"github.com/istr/strike/contract/endpoint"
	"github.com/istr/strike/contract/lane"
	"github.com/istr/strike/contract/primitive"
)

// #Vector is the union of all cross-validation test vector shapes, each
// discriminated by its concrete boundary literal.
#Vector: (#AssembleVector | #SpecHashVector | #AttestationVector |
	#StateDigestVector | #RenderKnownHostsVector) @go(-)

#AssembleVector: {
	boundary!:   "AssembleImage"
	description: string & !=""
	inputs: {
		// The base image the boundary starts from, stated in wire terms so any
		// implementation constructs it instead of naming a library artifact.
		// The boundary rebuilds the manifest, so the base contributes its media
		// types and its config blob, and nothing else. The boundary is defined
		// for a zero-layer base only, so the base declares no layer set; a base
		// with layers needs descriptors and blobs, which is a schema change.
		base: {
			manifest_media_type: string & !=""
			config_media_type:   string & !=""
			// config_json_base64 is the base config blob, byte-exact. Its
			// sha256 is the config digest a constructing implementation writes
			// into the base manifest.
			config_json_base64: primitive.#Base64
		}
		// PackSpec fields (subset used by AssembleImage). Absent when the pack
		// adds no files, config or annotations to its base.
		spec?: {
			files?:  [lane.#PackFile, ...lane.#PackFile]
			config?: lane.#ImageConfig & struct.MinFields(1)
			annotations?: {
				[string]: string & !=""
			} & struct.MinFields(1)
		} & struct.MinFields(1)
		// ref -> {content_base64, mode}.
		files?: {
			[string]: {
				content_base64: primitive.#Base64
				mode:           int
			}
		} & struct.MinFields(1)
	}
	// expected is normative: every conforming implementation reproduces it.
	expected: {
		// diff_ids is the uncompressed per-layer identity, the only per-layer
		// key that survives a re-encoding (ADR-046). It is also carried inside
		// config_json_base64; the separate list localizes a failure to tar
		// canonicalization rather than to config serialization. Absent when
		// the boundary appends no layer.
		diff_ids?: [primitive.#Digest, ...primitive.#Digest]
		// config_json_base64 is the assembled config blob, byte-exact. It
		// encodes reference decisions a second implementation must reproduce,
		// among them the zero creation timestamp and one empty history entry
		// per appended layer; they are stated here, not derived from the OCI
		// image-config specification.
		config_json_base64: primitive.#Base64
	}
	// go_ggcr_reference is NOT normative. These digests are a property of the
	// reference implementation -- the Go standard library's json and flate
	// encoders and the go-containerregistry types layered on them -- not of the
	// boundary. The layer digest inside the manifest covers a compressed blob
	// and DEFLATE output is not specified by compression level, so a second
	// implementation neither reproduces nor checks them; they pin the reference
	// against its own regression (ADR-046).
	go_ggcr_reference: {
		manifest_digest: primitive.#Digest
		config_digest:   primitive.#Digest
	}
}

#SpecHashVector: {
	boundary!:   "SpecHash"
	description: string & !=""
	inputs: {
		// The step fields the hash reads. Absent when the step declares
		// neither args nor env.
		step?: {
			args?: [string, ...string]
			env?: {
				[string]: string & !=""
			} & struct.MinFields(1)
		} & struct.MinFields(1)
		image_digest: primitive.#Digest
		input_hashes?: {
			[string]: primitive.#Digest
		} & struct.MinFields(1)
		source_hashes?: {
			[string]: primitive.#Digest
		} & struct.MinFields(1)
	}
	expected: {
		hash: primitive.#Digest
	}
}

#AttestationVector: {
	boundary!:   "ValidateAttestation"
	description: string & !=""
	inputs: {
		attestation: _
	}
	expected: #AttestationValid | #AttestationInvalid
}

// #AttestationValid expects the attestation of the vector to validate.
#AttestationValid: {
	valid!: true
}

// #AttestationInvalid expects the attestation of the vector to fail
// validation with an error that contains error_contains.
#AttestationInvalid: {
	valid!:         false
	error_contains: string & !=""
}

#StateDigestVector: {
	boundary!:   "StateDigest"
	description: string & !=""
	// inputs is absent for a case without captures, whose digest is the
	// SHA-256 of the empty byte sequence.
	inputs?: {
		// The capture fields carry the grammars the contract already owns. The
		// Go fixture decodes name and image as plain strings because
		// deploy.NewCaptureSnap takes them that way; the schema, not the
		// fixture, holds every vector to those grammars.
		captures: [{
			name:          primitive.#Identifier
			image:         primitive.#ImageRef
			output_base64: primitive.#Base64
		}, ...{
			name:          primitive.#Identifier
			image:         primitive.#ImageRef
			output_base64: primitive.#Base64
		}]
	}
	expected: {
		digest: primitive.#Digest
	}
}

#RenderKnownHostsVector: {
	boundary!:   "RenderKnownHosts"
	description: string & !=""
	inputs: {
		// The front's lane-wide synthetic host keys. Every host is rendered on
		// one line per key, in the order of this list, and never with the peer's
		// own declared key (ADR-038), so the output is undefined without them
		// and they are an input to the boundary rather than a property of the
		// harness.
		front_key: [endpoint.#HostKey, ...endpoint.#HostKey]
		peers?:    [endpoint.#Endpoint, ...endpoint.#Endpoint]
	}
	// expected is absent for a peer set with no ssh peer: the boundary then
	// renders nothing.
	expected?: {
		content_base64: primitive.#Base64
	}
}
