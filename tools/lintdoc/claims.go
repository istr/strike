package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	"cuelang.org/go/cue/load"
)

const (
	// ledgerPackage is the directory of the claims ledger, the contract package
	// whose value ledger holds the claims (ADR-061 D5).
	ledgerPackage = "contract/claims"

	// formatRecord is the number of the first record in the format of ADR-061
	// D1. From it on, a record numbers its decisions and lists the claims it
	// makes in Confirmation.
	formatRecord = "061"
)

var (
	// docMarker is a claim marker in a documentation file.
	docMarker = regexp.MustCompile(`\[(C-[0-9]{3})\]`)

	// goMarker is a claim marker, a line of a Go comment.
	goMarker = regexp.MustCompile(`^// claim: (C-[0-9]{3})$`)

	// listedClaim is a claim a record lists in its Confirmation.
	listedClaim = regexp.MustCompile(`^- (C-[0-9]{3}) `)

	// decisionItem is a decision a record in the format of ADR-061 D1 numbers.
	decisionItem = regexp.MustCompile(`^([0-9]+)\. `)

	// decisionSource is a source that names a decision of a record.
	decisionSource = regexp.MustCompile(`^(ADR-[0-9]{3}) D([0-9]+)$`)

	// heading is a Markdown heading in the ATX form.
	heading = regexp.MustCompile(`^#{1,6} +(.*)$`)
)

// marker is one claim marker: the claim it names, the place it marks, spelled
// as a claim lists the place, and its position. A marker in a Markdown file
// marks the file and the slug of the heading above it; a marker in the
// Confirmation of a record marks the record; a marker in a Go comment marks
// the function whose doc comment holds it, spelled <dir>.<Name>, and nothing
// in any other comment.
type marker struct {
	id    string
	place string
	pos   token.Pos
}

// facts holds what the ledger checks read of the module tree. marked holds
// the id and the place of every marker, joined by a space.
type facts struct {
	headings   map[string]map[string]bool
	records    map[string]bool
	decisions  map[string]map[string]bool
	superseded map[string]bool
	principles map[string]bool
	funcs      map[string]bool
	marked     map[string]bool
	markers    []marker
}

// checkClaims records every finding of ADR-061 D5 against the claims ledger:
// a name a claim gives that does not exist; an evidence entry without the
// marker of its claim, and a marker whose claim does not list the place it
// marks; a place a claim is sourced in that carries no marker of it; a claim
// in the target state that names no open roadmap item; a claim in the actual
// state that names one; a claim that names a record superseded in full; and a
// claim or a marker that uses a retired id.
func (g *gate) checkClaims() error {
	ledger, err := g.ledger()
	if err != nil {
		return err
	}
	ids, claims := ledgerClaims(ledger)
	f, err := g.readFacts(claims)
	if err != nil {
		return err
	}
	retired := map[string]bool{}
	for _, id := range strs(ledger, "retired") {
		retired[id] = true
	}
	// listed holds the id of every claim, and the id and each place the
	// claim lists, joined by a space.
	listed := map[string]bool{}
	for i, id := range ids {
		listed[id] = true
		if retired[id] {
			g.reportLedger(fmt.Sprintf("claim %s uses a retired id", id))
		}
		g.checkClaim(f, id, claims[i], listed)
	}
	for _, m := range f.markers {
		g.checkMarker(m, retired, listed)
	}
	return nil
}

// ledger loads the claims package and returns its value ledger, which does
// not exist while the ledger holds no entry.
func (g *gate) ledger() (cue.Value, error) {
	insts := load.Instances([]string{"./" + ledgerPackage}, &load.Config{Dir: g.root.Name()})
	if err := insts[0].Err; err != nil {
		return cue.Value{}, fmt.Errorf("load %s: %w", ledgerPackage, err)
	}
	v := cuecontext.New().BuildInstance(insts[0])
	if err := v.Err(); err != nil {
		return cue.Value{}, fmt.Errorf("build %s: %w", ledgerPackage, err)
	}
	return v.LookupPath(cue.ParsePath("ledger")), nil
}

// ledgerClaims returns the ids and the values of the claims of the ledger, in
// the order the ledger writes them.
func ledgerClaims(ledger cue.Value) ([]string, []cue.Value) {
	iter, err := ledger.LookupPath(cue.ParsePath("claims")).Fields()
	if err != nil {
		return nil, nil
	}
	var ids []string
	var claims []cue.Value
	for iter.Next() {
		ids = append(ids, iter.Selector().Unquoted())
		claims = append(claims, iter.Value())
	}
	return ids, claims
}

// checkClaim records the findings of the claim id and notes in listed every
// place it lists.
func (g *gate) checkClaim(f *facts, id string, v cue.Value, listed map[string]bool) {
	for _, src := range strs(v, "sources") {
		g.checkSource(f, id, src, listed)
	}
	for _, p := range strs(v, "principles") {
		if !f.principles[p] {
			g.reportLedger(missing(id, "principle", p))
		}
	}
	for _, record := range strs(v, "adrs") {
		switch {
		case !f.records[record]:
			g.reportLedger(missing(id, "record", record))
		case f.superseded[record]:
			g.reportLedger(superseded(id, record))
		}
	}
	for _, name := range evidence(v) {
		listed[id+" "+name] = true
		switch {
		case !f.funcs[name]:
			g.reportLedger(missing(id, "evidence", name))
		case !f.marked[id+" "+name]:
			g.reportLedger(fmt.Sprintf("claim %s names the evidence %q, which carries no marker of it", id, name))
		}
	}
	actual := str(v.LookupPath(cue.ParsePath("state"))) == "is"
	g.checkRoadmap(id, actual, strs(v, "roadmap"))
}

// checkSource records the findings of one source of the claim id, a
// documentation file and the slug of a heading or a decision of a record, and
// notes in listed the place it names.
func (g *gate) checkSource(f *facts, id, src string, listed map[string]bool) {
	if m := decisionSource.FindStringSubmatch(src); m != nil {
		listed[id+" "+m[1]] = true
		g.checkDecision(f, id, src, m[1], m[2])
		return
	}
	listed[id+" "+src] = true
	file, anchor, _ := strings.Cut(src, "#")
	switch {
	case !f.headings[file][anchor]:
		g.reportLedger(missing(id, "source", src))
	case !f.marked[id+" "+src]:
		g.reportLedger(unmarked(id, src))
	}
}

// checkDecision records a source of the claim id that names a decision of a
// record that does not exist or, from ADR-061 on, a decision the record does
// not number; a record superseded in full; and a record from ADR-061 on whose
// Confirmation does not list the claim.
func (g *gate) checkDecision(f *facts, id, src, record, decision string) {
	format := record[len(adrPrefix):] >= formatRecord
	switch {
	case !f.records[record], format && !f.decisions[record][decision]:
		g.reportLedger(missing(id, "source", src))
	case f.superseded[record]:
		g.reportLedger(superseded(id, record))
	case format && !f.marked[id+" "+record]:
		g.reportLedger(unmarked(id, record))
	}
}

// checkRoadmap records a roadmap item the claim id names that does not exist,
// an open item a claim in the actual state names, and a claim in the target
// state that names no open item. An item is open while its file is in
// roadmap/ and done once it is in roadmap/completed/.
func (g *gate) checkRoadmap(id string, actual bool, items []string) {
	open := false
	for _, item := range items {
		switch {
		case g.exists(path.Join("roadmap", item+".md")):
			open = true
			if actual {
				g.reportLedger(fmt.Sprintf("claim %s is in the actual state, but names the open roadmap item %q", id, item))
			}
		case !g.exists(path.Join("roadmap", "completed", item+".md")):
			g.reportLedger(missing(id, "roadmap item", item))
		}
	}
	if !actual && !open {
		g.reportLedger(fmt.Sprintf("claim %s is in the target state, but no roadmap item it names is open", id))
	}
}

// checkMarker records a marker that uses a retired id, names no claim of the
// ledger, stands in a Go comment that is not the doc comment of a function,
// or marks a place its claim does not list.
func (g *gate) checkMarker(m marker, retired, listed map[string]bool) {
	var msg string
	switch {
	case retired[m.id]:
		msg = "uses a retired id"
	case !listed[m.id]:
		msg = "names no claim of the ledger"
	case m.place == "":
		msg = "is not in the doc comment of a function"
	case !listed[m.id+" "+m.place]:
		msg = fmt.Sprintf("marks %q, which the claim does not list", m.place)
	default:
		return
	}
	g.found = append(g.found, fmt.Sprintf("%s: marker of %s %s", g.fset.Position(m.pos), m.id, msg))
}

// readFacts reads the module tree for the ledger checks: the headings and the
// claim markers of every Markdown file; the records, with the decisions and
// the listed claims of those in the format of ADR-061 D1; the principles and
// the records superseded in full of the ADR index; and the functions and the
// claim markers of every Go package that an evidence entry of claims names or
// that holds a marker.
func (g *gate) readFacts(claims []cue.Value) (*facts, error) {
	f := &facts{
		headings:   map[string]map[string]bool{},
		records:    map[string]bool{},
		decisions:  map[string]map[string]bool{},
		superseded: map[string]bool{},
		principles: map[string]bool{},
		funcs:      map[string]bool{},
		marked:     map[string]bool{},
	}
	dirs := map[string]bool{}
	for _, c := range claims {
		for _, name := range evidence(c) {
			dir, _, _ := strings.Cut(name, ".")
			dirs[dir] = true
		}
	}
	err := g.walkTree(func(name string, d fs.DirEntry) error {
		switch path.Ext(d.Name()) {
		case ".md":
			return g.readMarkdown(f, name)
		case ".go":
			src, readErr := fs.ReadFile(g.root.FS(), name)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(src), "claim: C-") {
				dirs[path.Dir(name)] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = g.readRecords(f); err != nil {
		return nil, err
	}
	if err = g.readIndex(f); err != nil {
		return nil, err
	}
	return f, g.readFuncs(f, dirs)
}

// readMarkdown notes the slugs of the headings of a Markdown file and its
// claim markers.
func (g *gate) readMarkdown(f *facts, name string) error {
	content, err := fs.ReadFile(g.root.FS(), name)
	if err != nil {
		return err
	}
	slugs := map[string]bool{}
	f.headings[name] = slugs
	var file *token.File
	current, fenced, off := "", false, 0
	for _, line := range strings.SplitAfter(string(content), "\n") {
		trimmed := strings.TrimSpace(line)
		h := heading.FindStringSubmatch(trimmed)
		switch {
		case strings.HasPrefix(trimmed, "```"), strings.HasPrefix(trimmed, "~~~"):
			fenced = !fenced
		case fenced:
			// A fenced code block holds neither a heading nor a marker.
		case h != nil:
			current = slug(h[1])
			slugs[current] = true
		default:
			blanked := blankCodeSpans(line)
			for _, loc := range docMarker.FindAllStringSubmatchIndex(blanked, -1) {
				if file == nil {
					file = g.file(name, content)
				}
				f.addMarker(blanked[loc[2]:loc[3]], name+"#"+current, file.Pos(off+loc[0]))
			}
		}
		off += len(line)
	}
	return nil
}

// slug returns the anchor of a heading: its text in lower case, every space a
// hyphen, and every character other than a letter, a digit, a hyphen and an
// underscore dropped.
func slug(title string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// readRecords notes every record, and for each from ADR-061 on the decisions
// it numbers and the claims its Confirmation lists.
func (g *gate) readRecords(f *facts) error {
	entries, err := fs.ReadDir(g.root.FS(), adrDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isADRFile(name) {
			continue
		}
		// The record is the prefix and the three digits of its number.
		record := name[:len(adrPrefix)+3]
		f.records[record] = true
		if record[len(adrPrefix):] < formatRecord {
			continue
		}
		if readErr := g.readFormatRecord(f, record, path.Join(adrDir, name)); readErr != nil {
			return readErr
		}
	}
	return nil
}

// readFormatRecord notes the decisions a record in the format of ADR-061 D1
// numbers in its Decision section and the claims its Confirmation lists.
func (g *gate) readFormatRecord(f *facts, record, name string) error {
	content, err := fs.ReadFile(g.root.FS(), name)
	if err != nil {
		return err
	}
	decisions := map[string]bool{}
	f.decisions[record] = decisions
	file := g.file(name, content)
	section, off := "", 0
	for _, line := range strings.SplitAfter(string(content), "\n") {
		if strings.HasPrefix(line, "## ") {
			section = strings.TrimSpace(line)
		}
		if m := decisionItem.FindStringSubmatch(line); m != nil && section == "## Decision" {
			decisions[m[1]] = true
		}
		if m := listedClaim.FindStringSubmatch(line); m != nil && section == "## Confirmation" {
			f.addMarker(m[1], record, file.Pos(off))
		}
		off += len(line)
	}
	return nil
}

// readIndex notes the principles under "By principle" in the ADR index and
// every record whose status in the table under "By number" is superseded.
func (g *gate) readIndex(f *facts) error {
	content, err := fs.ReadFile(g.root.FS(), path.Join(adrDir, adrIndexName))
	if err != nil {
		return err
	}
	section := ""
	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, "## ") {
			section = strings.TrimSpace(line)
		}
		if p, ok := strings.CutPrefix(line, "### "); ok && section == "## By principle" {
			f.principles[strings.TrimSpace(p)] = true
		}
		cells := strings.Split(line, "|")
		if section == "## By number" && len(cells) > 3 && strings.HasPrefix(strings.TrimSpace(cells[3]), "Superseded by") {
			f.superseded[adrPrefix+strings.TrimSpace(cells[1])] = true
		}
	}
	return nil
}

// readFuncs notes every function without a receiver in the Go files of dirs,
// spelled <dir>.<Name>, and every claim marker in their comments. A directory
// that cannot be read holds none, and an evidence entry that names a function
// in it is a finding.
func (g *gate) readFuncs(f *facts, dirs map[string]bool) error {
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		entries, err := fs.ReadDir(g.root.FS(), dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || path.Ext(e.Name()) != ".go" {
				continue
			}
			if readErr := g.readGoFile(f, dir, path.Join(dir, e.Name())); readErr != nil {
				return readErr
			}
		}
	}
	return nil
}

// readGoFile notes the functions without a receiver of one Go file in dir and
// the claim markers in its comments.
func (g *gate) readGoFile(f *facts, dir, name string) error {
	src, err := fs.ReadFile(g.root.FS(), name)
	if err != nil {
		return err
	}
	file, err := parser.ParseFile(g.fset, name, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	docs := map[*ast.CommentGroup]string{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
			f.funcs[dir+"."+fn.Name.Name] = true
			docs[fn.Doc] = dir + "." + fn.Name.Name
		}
	}
	for _, group := range file.Comments {
		for _, c := range group.List {
			if m := goMarker.FindStringSubmatch(c.Text); m != nil {
				f.addMarker(m[1], docs[group], c.Pos())
			}
		}
	}
	return nil
}

// addMarker notes a marker of the claim id at place.
func (f *facts) addMarker(id, place string, pos token.Pos) {
	f.markers = append(f.markers, marker{id: id, place: place, pos: pos})
	f.marked[id+" "+place] = true
}

// exists reports whether name is a file or directory in the tree.
func (g *gate) exists(name string) bool {
	_, err := fs.Stat(g.root.FS(), name)
	return err == nil
}

// elems returns the elements of the list field of v, none when v has no such
// field.
func elems(v cue.Value, field string) []cue.Value {
	iter, err := v.LookupPath(cue.ParsePath(field)).List()
	if err != nil {
		return nil
	}
	var out []cue.Value
	for iter.Next() {
		out = append(out, iter.Value())
	}
	return out
}

// strs returns the strings of the list field of v.
func strs(v cue.Value, field string) []string {
	var out []string
	for _, e := range elems(v, field) {
		out = append(out, str(e))
	}
	return out
}

// evidence returns the function each evidence entry of the claim v names, a
// test or a gate check.
func evidence(v cue.Value) []string {
	var names []string
	for _, e := range elems(v, "evidence") {
		name := str(e.LookupPath(cue.ParsePath("test")))
		if name == "" {
			name = str(e.LookupPath(cue.ParsePath("check")))
		}
		names = append(names, name)
	}
	return names
}

// str returns the string v holds, or "" when v holds none.
func str(v cue.Value) string {
	s, err := v.String()
	if err != nil {
		return ""
	}
	return s
}

// missing is the finding of a name the claim id gives that does not exist.
func missing(id, kind, name string) string {
	return fmt.Sprintf("claim %s names the %s %q, which does not exist", id, kind, name)
}

// superseded is the finding of a record superseded in full that the claim id
// names.
func superseded(id, record string) string {
	return fmt.Sprintf("claim %s names %q, which is superseded in full", id, record)
}

// unmarked is the finding of a place the claim id is sourced in that carries
// no marker of it.
func unmarked(id, place string) string {
	return fmt.Sprintf("claim %s is sourced in %q, which carries no marker of it", id, place)
}

// reportLedger records one finding of the ledger. A value of the evaluated
// ledger unifies the schema with an entry, and its position may name either,
// so the finding names the package, and the claim id in it locates the entry.
func (g *gate) reportLedger(msg string) {
	g.found = append(g.found, ledgerPackage+": "+msg)
}
