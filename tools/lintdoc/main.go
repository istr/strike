// Command lintdoc gates the eight tree-wide source checks that need no Go type
// information: every non-test Markdown, Go, CUE and SVG file in the module
// tree is printable ASCII; every ADR file on disk is referenced from the ADR
// index; every base64-encoded DER blob embedded in a source, fixture or
// documentation file is one the allowlist in derblobs.go names;
// docs/FIXTURE-TRUST-ANCHOR.md records exactly the fixture half of that
// allowlist; every Containerfile, compose file and dev container
// configuration takes its images by digest and every Containerfile starts only
// the programs its policy in containers.go names; every relative link in a
// Markdown file names a file or directory in the tree; every claim of the
// claims ledger in contract/claims names what exists, carries its markers and
// stands in a state its evidence and roadmap items allow, and every claim
// marker names a claim that lists the place it marks (ADR-061 D5); and every
// record from ADR-061 on has the format of ADR-061 D1, and no record carries
// more revising amendments than ADR-061 D3 allows. They walk the module tree
// from the directory holding go.mod, because most of the covered files sit in
// directories that hold no Go package at all.
//
// The command takes no arguments: what it checks is the module tree it is run
// in, not a package pattern. A finding is rendered as file:line:column against
// the offending file, so an editor can jump to it, and a non-empty finding set
// exits non-zero.
package main

import (
	"go/token"
	"log"
	"os"
)

func main() {
	log.SetFlags(0)
	root, err := moduleRoot()
	if err != nil {
		log.Fatal(err)
	}
	g := &gate{root: root, fset: token.NewFileSet()}
	if walkErr := g.walkASCII(); walkErr != nil {
		log.Fatal(walkErr)
	}
	if adrErr := g.checkADRIndex(); adrErr != nil {
		log.Fatal(adrErr)
	}
	if blobErr := g.checkDERBlobs(); blobErr != nil {
		log.Fatal(blobErr)
	}
	if recordErr := g.checkAnchorRecord(); recordErr != nil {
		log.Fatal(recordErr)
	}
	if containerErr := g.checkContainers(); containerErr != nil {
		log.Fatal(containerErr)
	}
	if linkErr := g.checkLinks(); linkErr != nil {
		log.Fatal(linkErr)
	}
	if claimErr := g.checkClaims(); claimErr != nil {
		log.Fatal(claimErr)
	}
	if formatErr := g.checkRecords(); formatErr != nil {
		log.Fatal(formatErr)
	}
	for _, f := range g.found {
		log.Print(f)
	}
	if len(g.found) > 0 {
		os.Exit(1)
	}
}
