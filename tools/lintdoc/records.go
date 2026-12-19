package main

import (
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// maxAmendments is the number of revising amendments a record may carry
	// (ADR-061 D3).
	maxAmendments = 5

	// amendmentPrefix starts the title of every amendment of a record.
	amendmentPrefix = "Amendment "

	// retrospectiveTitle is what the title of a retrospective amendment reads
	// after its date. Such an amendment revises nothing and is not counted
	// (ADR-061 D2).
	retrospectiveTitle = "Considered Options (retrospective)"

	// sourcesPrefix starts the title of the section of sources that may follow
	// Principles.
	sourcesPrefix = "Sources"

	// rejectedMark introduces the reason an option is rejected for.
	rejectedMark = "Rejected because"

	// assumptionsFinding is the finding of an Assumptions section that is
	// neither numbered nor None.
	assumptionsFinding = "Assumptions is neither numbered A1, A2 and on nor the line None."
)

// frozenAmendments names every record that carried more than maxAmendments
// revising amendments when ADR-061 was drafted, with the count it stands at
// until a successor consolidates it (ADR-061 D3). An entry leaves the list
// when its record is superseded in full; no entry is added.
var frozenAmendments = map[string]int{
	"ADR-040": 9,
	"ADR-046": 7,
	"ADR-049": 14,
	"ADR-051": 8,
	"ADR-055": 8,
}

// formatSections are the sections of a record in the format of ADR-061 D1, in
// their order.
var formatSections = []string{
	"Status", "Context", "Decision Drivers", "Considered Options", "Decision",
	"Assumptions", "Consequences", "Confirmation", "Revisit when", "Principles",
}

var (
	// driverItem starts a decision driver.
	driverItem = regexp.MustCompile(`^- DR([0-9]+) `)

	// optionItem starts a considered option.
	optionItem = regexp.MustCompile(`^- O([0-9]+) `)

	// assumptionItem starts an assumption.
	assumptionItem = regexp.MustCompile(`^- A([0-9]+) `)

	// driverRef cites a decision driver.
	driverRef = regexp.MustCompile(`\bDR([0-9]+)\b`)

	// chosenRef names the option a decision chooses.
	chosenRef = regexp.MustCompile(`\(O([0-9]+)\)`)
)

// item is a numbered item of a section: the number its first line gives, and
// its text, the lines of the item joined by single spaces.
type item struct {
	n    string
	text string
}

// checkRecords records the findings of ADR-061 D1 in every record from ADR-061
// on, at the start of the record, and the findings of ADR-061 D3 over the
// revising amendments of every record, against the ADR directory.
func (g *gate) checkRecords() error {
	fsys := g.root.FS()
	entries, err := fs.ReadDir(fsys, adrDir)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isADRFile(name) {
			continue
		}
		rel := path.Join(adrDir, name)
		content, readErr := fs.ReadFile(fsys, rel)
		if readErr != nil {
			return readErr
		}
		// The record is the prefix and the three digits of its number.
		record := name[:len(adrPrefix)+3]
		titles, _ := recordSections(string(content))
		counts[record] = revisingAmendments(titles)
		if record[len(adrPrefix):] < formatRecord {
			continue
		}
		findings := recordFormat(string(content))
		if len(findings) == 0 {
			continue
		}
		file := g.file(rel, content)
		for _, msg := range findings {
			g.report(file, 0, msg)
		}
	}
	f := &facts{principles: map[string]bool{}, superseded: map[string]bool{}}
	if err = g.readIndex(f); err != nil {
		return err
	}
	for _, msg := range amendmentFindings(counts, f.superseded) {
		g.found = append(g.found, adrDir+": "+msg)
	}
	return nil
}

// recordFormat returns the findings of ADR-061 D1 in the content of a record:
// a section of the format that is missing or out of order, and a section that
// is not one of it; fewer than two considered options; an option no decision
// chooses that cites no driver after "Rejected because"; a driver that is
// cited but not numbered, and a driver that no rejection and no decision
// cites; and an Assumptions section that is neither numbered nor None.
//
// claim: C-001
func recordFormat(content string) []string {
	titles, body := recordSections(content)
	options := listItems(body["Considered Options"], optionItem)
	decisions := listItems(body["Decision"], decisionItem)
	cited := map[string]bool{}
	found := sectionFindings(titles)
	found = append(found, optionFindings(options, decisions, cited)...)
	found = append(found, driverFindings(body, decisions, cited)...)
	return append(found, assumptionFindings(body["Assumptions"])...)
}

// recordSections returns the titles of the level-two headings of a record in
// their order, and the lines below each heading up to the next, keyed by its
// title. A line in fenced code is no heading.
func recordSections(content string) ([]string, map[string][]string) {
	var titles []string
	body := map[string][]string{}
	title, fenced := "", false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fenced = !fenced
		}
		if t, ok := strings.CutPrefix(line, "## "); ok && !fenced {
			title = strings.TrimSpace(t)
			titles = append(titles, title)
			continue
		}
		if title != "" {
			body[title] = append(body[title], line)
		}
	}
	return titles, body
}

// sectionFindings returns a finding for every section of the format that a
// record lacks or holds out of order, and for every other section except one
// whose title starts with Sources directly after the sections of the format
// and the amendments after them.
func sectionFindings(titles []string) []string {
	var found []string
	next := 0
	for _, want := range formatSections {
		i := slices.Index(titles[next:], want)
		if i < 0 {
			found = append(found, fmt.Sprintf("section %q is missing or out of order", want))
			continue
		}
		next += i + 1
	}
	for i, title := range titles {
		sources := i == next && strings.HasPrefix(title, sourcesPrefix)
		amendment := i >= next && strings.HasPrefix(title, amendmentPrefix)
		if !slices.Contains(formatSections, title) && !sources && !amendment {
			found = append(found, fmt.Sprintf("section %q is not a section of the format", title))
		}
	}
	return found
}

// optionFindings returns a finding for fewer than two considered options and
// for every option no decision chooses as (On) that cites no driver after
// "Rejected because", and notes in cited every driver such a rejection cites.
func optionFindings(options, decisions []item, cited map[string]bool) []string {
	var found []string
	if len(options) < 2 {
		found = append(found, "Considered Options holds fewer than two options")
	}
	chosen := map[string]bool{}
	for _, d := range decisions {
		for _, m := range chosenRef.FindAllStringSubmatch(d.text, -1) {
			chosen[m[1]] = true
		}
	}
	for _, o := range options {
		if chosen[o.n] {
			continue
		}
		_, reason, _ := strings.Cut(o.text, rejectedMark)
		drivers := driverRef.FindAllStringSubmatch(reason, -1)
		if len(drivers) == 0 {
			found = append(found, fmt.Sprintf("option O%s is chosen by no decision and cites no driver after %q", o.n, rejectedMark))
		}
		for _, m := range drivers {
			cited[m[1]] = true
		}
	}
	return found
}

// driverFindings returns a finding for every driver Considered Options or
// Decision cites that Decision Drivers does not number, and for every driver
// it numbers that neither a rejection nor a decision cites. cited holds the
// drivers the rejections cite; the drivers the decisions cite join it.
func driverFindings(body map[string][]string, decisions []item, cited map[string]bool) []string {
	for _, d := range decisions {
		for _, m := range driverRef.FindAllStringSubmatch(d.text, -1) {
			cited[m[1]] = true
		}
	}
	drivers := listItems(body["Decision Drivers"], driverItem)
	numbered := map[string]bool{}
	for _, d := range drivers {
		numbered[d.n] = true
	}
	var found []string
	seen := map[string]bool{}
	refs := strings.Join(slices.Concat(body["Considered Options"], body["Decision"]), "\n")
	for _, m := range driverRef.FindAllStringSubmatch(refs, -1) {
		if !numbered[m[1]] && !seen[m[1]] {
			seen[m[1]] = true
			found = append(found, fmt.Sprintf("driver DR%s is cited, but Decision Drivers does not number it", m[1]))
		}
	}
	for _, d := range drivers {
		if !cited[d.n] {
			found = append(found, fmt.Sprintf("driver DR%s is cited by no rejection and no decision", d.n))
		}
	}
	return found
}

// assumptionFindings returns a finding when the body of Assumptions is neither
// the line None. nor items numbered A1, A2 and on without a gap.
func assumptionFindings(body []string) []string {
	if strings.TrimSpace(strings.Join(body, "\n")) == "None." {
		return nil
	}
	n := 0
	numbered := true
	for _, line := range body {
		if line == "" || line[0] == ' ' {
			continue
		}
		n++
		m := assumptionItem.FindStringSubmatch(line)
		numbered = numbered && m != nil && m[1] == strconv.Itoa(n)
	}
	if numbered && n > 0 {
		return nil
	}
	return []string{assumptionsFinding}
}

// listItems returns the items of body that start with a line re matches,
// numbered by what re captures. An item runs up to the next line that starts
// in the first column; empty and indented lines continue it.
func listItems(body []string, re *regexp.Regexp) []item {
	var items []item
	open := false
	for _, line := range body {
		if m := re.FindStringSubmatch(line); m != nil {
			items = append(items, item{n: m[1], text: line})
			open = true
			continue
		}
		if line != "" && line[0] != ' ' {
			open = false
			continue
		}
		if open {
			items[len(items)-1].text += " " + strings.TrimSpace(line)
		}
	}
	return items
}

// revisingAmendments counts the amendments among the titles of a record,
// leaving out a retrospective amendment (ADR-061 D2, D3).
func revisingAmendments(titles []string) int {
	n := 0
	for _, title := range titles {
		_, after, _ := strings.Cut(title, " -- ")
		if strings.HasPrefix(title, amendmentPrefix) && after != retrospectiveTitle {
			n++
		}
	}
	return n
}

// amendmentFindings returns the findings of ADR-061 D3 over counts, the
// revising amendments of every record by its id, and superseded, the records
// superseded in full, which are not counted: a record above maxAmendments that
// frozenAmendments does not name, a record it names at another count, and an
// entry whose record is superseded in full or does not exist.
//
// claim: C-002
func amendmentFindings(counts map[string]int, superseded map[string]bool) []string {
	var found []string
	for _, record := range slices.Sorted(maps.Keys(counts)) {
		frozen, ok := frozenAmendments[record]
		n := counts[record]
		switch {
		case superseded[record]:
			// A record superseded in full is not counted.
		case ok && n != frozen:
			found = append(found, fmt.Sprintf("%s carries %d revising amendments, but stands frozen at %d", record, n, frozen))
		case !ok && n > maxAmendments:
			found = append(found, fmt.Sprintf("%s carries %d revising amendments, more than %d", record, n, maxAmendments))
		}
	}
	for _, record := range slices.Sorted(maps.Keys(frozenAmendments)) {
		if _, exists := counts[record]; superseded[record] || !exists {
			found = append(found, fmt.Sprintf("the frozen list names %s, which is superseded in full or does not exist", record))
		}
	}
	return found
}
