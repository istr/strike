package deploy

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"cuelang.org/go/cue"
	"github.com/istr/strike/internal/schema"
)

// TestTrustLayerConformance asserts that contract/trustlayers/trust-layers.cue (the
// single source for the sealed / engine-dependent / informational classification)
// agrees with where contract/attest/attestation.cue (internal collect-model) and
// contract/attest/predicate.cue (published statements) actually place each field.
// This is the machine-checkable form of
// the soundness note's "no E-link recorded as a V-link": the schemas are
// projections of the map and must not drift from it.
//
// Scope: every collect-model section (sealed, engineDependent, informational)
// and every published predicate the map names (the SLSA-provenance
// externalParameters, engine-context, informational). Field names only, never
// field types -- which keeps the check invariant under retyping while still
// pinning the duplicated sealed / externalParameters definitions against each
// other through the map they both project from.
func TestTrustLayerConformance(t *testing.T) {
	layers := schema.TrustLayers
	attestRoot := schema.Deploy

	// Expected field-name sets, derived from the single-source map. A row's
	// internal path carries the projection for both sides: the first segment
	// names the collect-model section, the second (with any "[]" dropped) names
	// the field label there, and the same label names the field in the published
	// predicate. A row nested below a collection ("sealed.artifacts[].digest")
	// surfaces at a nested position of the published statement rather than as a
	// predicate field, so it contributes to the section side only. A row absent
	// from the collect-model, which has no internal path, is published under its
	// logical id.
	wantInternal := map[string]map[string]bool{"sealed": {}, "engineDependent": {}, "informational": {}}
	wantPublished := map[string]map[string]bool{"slsa-provenance": {}, "engine-context": {}, "informational": {}}

	fieldIter, err := layers.LookupPath(cue.ParsePath("fields")).Fields()
	if err != nil {
		t.Fatalf("iterate trust-layer map: %v", err)
	}
	for fieldIter.Next() {
		key := fieldIter.Selector().Unquoted()
		entry := fieldIter.Value()

		internal := ""
		if iv := entry.LookupPath(cue.ParsePath("internal")); iv.IsConcrete() {
			if internal, err = iv.String(); err != nil {
				t.Fatalf("field %q: read internal: %v", key, err)
			}
		}
		published, err := entry.LookupPath(cue.ParsePath("published")).String()
		if err != nil {
			t.Fatalf("field %q: read published: %v", key, err)
		}

		section, label, nested := internal, key, false
		if i := strings.IndexByte(internal, '.'); i >= 0 {
			section, label = internal[:i], internal[i+1:]
			if j := strings.IndexByte(label, '.'); j >= 0 {
				label, nested = label[:j], true
			}
			label = strings.TrimSuffix(label, "[]")
		}
		if set, ok := wantInternal[section]; ok {
			set[label] = true
		}
		if set, ok := wantPublished[published]; ok && !nested {
			set[label] = true
		}
	}

	cases := []struct {
		want map[string]bool
		def  string
	}{
		{wantInternal["sealed"], "#Sealed"},
		{wantInternal["engineDependent"], "#EngineDependent"},
		{wantInternal["informational"], "#Informational"},
		{wantPublished["slsa-provenance"], "#StrikeExternalParameters"},
		{wantPublished["engine-context"], "#EngineContextPredicate"},
		{wantPublished["informational"], "#InformationalPredicate"},
	}
	for _, c := range cases {
		assertFieldSet(t, attestRoot, c.def, c.want)
	}
}

// TestLayerDecisionProcedure asserts that a field's trust layer is a pure
// consequence of its provenance, per the decision procedure in
// ATTESTATION-SOUNDNESS-AND-THE-TRUST-BOUNDARY.md. trust-layers.cue encodes the
// rules once, as the data map layerOf; this test restates them independently and
// fails if the two disagree -- so the procedure is checked against a spec, not
// against itself. It also pins two structural invariants: a field's derived layer
// matches the section it lives in, and only a CP-observed fact may be
// declaration-hardened.
func TestLayerDecisionProcedure(t *testing.T) {
	layers := schema.TrustLayers

	// The rules, restated independently of the CUE: sealed is CP-sealed canonical
	// bytes or a CP-verified external observation; engine-dependent is an engine
	// chain assertion; everything else carries no trust claim.
	wantLayerOf := map[string]string{
		"cpSealed":             "sealed",
		"cpObserved":           "sealed",
		"engineChainAssertion": "engine-dependent",
		"engineSelfReport":     "informational",
		"containerProduced":    "informational",
		"hostAsserted":         "informational",
	}
	gotLayerOf := map[string]string{}
	mapIter, err := layers.LookupPath(cue.ParsePath("layerOf")).Fields()
	if err != nil {
		t.Fatalf("iterate layerOf: %v", err)
	}
	for mapIter.Next() {
		v, verr := mapIter.Value().String()
		if verr != nil {
			t.Fatalf("layerOf[%s]: %v", mapIter.Selector().Unquoted(), verr)
		}
		gotLayerOf[mapIter.Selector().Unquoted()] = v
	}
	if !reflect.DeepEqual(gotLayerOf, wantLayerOf) {
		t.Errorf("layerOf disagrees with the decision rules (totality / exclusivity / correctness):\n  got:  %v\n  want: %v", gotLayerOf, wantLayerOf)
	}

	// Section -> layer, for the structural cross-check below.
	sectionLayer := map[string]string{}
	secIter, err := layers.LookupPath(cue.ParsePath("sections")).Fields()
	if err != nil {
		t.Fatalf("iterate sections: %v", err)
	}
	for secIter.Next() {
		l, lerr := secIter.Value().LookupPath(cue.ParsePath("layer")).String()
		if lerr != nil {
			t.Fatalf("sections[%s].layer: %v", secIter.Selector().Unquoted(), lerr)
		}
		sectionLayer[secIter.Selector().Unquoted()] = l
	}

	fieldIter, err := layers.LookupPath(cue.ParsePath("fields")).Fields()
	if err != nil {
		t.Fatalf("iterate fields: %v", err)
	}
	for fieldIter.Next() {
		key := fieldIter.Selector().Unquoted()
		entry := fieldIter.Value()

		prov, err := entry.LookupPath(cue.ParsePath("provenance")).String()
		if err != nil {
			t.Fatalf("field %q: read provenance: %v", key, err)
		}
		layer, err := entry.LookupPath(cue.ParsePath("layer")).String()
		if err != nil {
			t.Fatalf("field %q: read derived layer: %v", key, err)
		}

		// The derived layer must equal layerOf[provenance] -- i.e. CUE actually
		// performed the derivation, not a stray literal that happens to type-check.
		if want := wantLayerOf[prov]; layer != want {
			t.Errorf("field %q: derived layer %q != layerOf[%q]=%q", key, layer, prov, want)
		}

		// The derived layer must match the section the field occupies in the
		// collect-model; each section carries the layer of the same name.
		// Skip fields absent from the collect-model, which have no internal path.
		internal := ""
		if iv := entry.LookupPath(cue.ParsePath("internal")); iv.IsConcrete() {
			if internal, err = iv.String(); err != nil {
				t.Fatalf("field %q: read internal: %v", key, err)
			}
		}
		section := internal
		if i := strings.IndexByte(internal, '.'); i >= 0 {
			section = internal[:i]
		}
		if secL, ok := sectionLayer[section]; ok && secL != layer {
			t.Errorf("field %q: derived layer %q contradicts section %q (layer %q)", key, layer, section, secL)
		}

		// Only a CP-observed fact may be declaration-hardened: you cannot check an
		// observation that was never made.
		hardened, err := entry.LookupPath(cue.ParsePath("hardenedByDeclaration")).Bool()
		if err != nil {
			t.Fatalf("field %q: read hardenedByDeclaration: %v", key, err)
		}
		if hardened && prov != "cpObserved" {
			t.Errorf("field %q: hardenedByDeclaration=true requires provenance cpObserved, got %q", key, prov)
		}
	}
}

// assertFieldSet checks that the CUE definition at def has exactly the field
// names in want. Optional fields are included: the predicate and section fields
// are declared optional, and a plain LookupPath does not resolve them.
func assertFieldSet(t *testing.T, root cue.Value, def string, want map[string]bool) {
	t.Helper()
	got := map[string]bool{}
	iter, err := root.LookupPath(cue.ParsePath(def)).Fields(cue.Optional(true))
	if err != nil {
		t.Fatalf("%s: iterate fields: %v", def, err)
	}
	for iter.Next() {
		got[iter.Selector().Unquoted()] = true
	}
	if !equalStringSets(got, want) {
		t.Errorf("%s field set disagrees with trust-layers.cue:\n  got:  %v\n  want: %v",
			def, sortedKeys(got), sortedKeys(want))
	}
}

func equalStringSets(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
