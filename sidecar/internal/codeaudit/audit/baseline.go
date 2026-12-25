package audit

import (
	"errors"
	"os"
	"sort"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"
)

// AuditRef points at the audit that saw a finding.
type AuditRef struct {
	AuditID string `json:"audit_id"`
	Commit  string `json:"commit,omitempty"`
	At      string `json:"at"`
}

// HistoryEvent is one line of a finding's life.
type HistoryEvent struct {
	AuditID string `json:"audit_id"`
	At      string `json:"at"`
	Event   string `json:"event"` // new | reopened | still_present | fixed
	Hits    int    `json:"hits,omitempty"`
	Passes  int    `json:"passes,omitempty"`
}

// Detail is the latest full description of a finding: what the evidence pack is built from.
type Detail struct {
	Merged       Merged   `json:"merged"`
	Basis        string   `json:"basis"`
	Verification *Verdict `json:"verification,omitempty"`
}

// BaselineEntry is one vulnerability of a repository across audits.
type BaselineEntry struct {
	StableKey     string         `json:"stable_key"`
	File          string         `json:"file"`
	Line          int            `json:"line"`
	VulnClass     string         `json:"vuln_class"`
	Anchor        string         `json:"anchor"`
	Symbol        string         `json:"symbol,omitempty"`
	Title         string         `json:"title"`
	Severity      string         `json:"severity"`
	Status        string         `json:"status"` // open | fixed
	Hits          int            `json:"hits"`
	Passes        int            `json:"passes"`
	FirstSeen     AuditRef       `json:"first_seen"`
	LastSeen      AuditRef       `json:"last_seen"`
	FixedAt       *AuditRef      `json:"fixed_at,omitempty"`
	NotRedetected bool           `json:"not_redetected,omitempty"`
	Reopened      bool           `json:"reopened,omitempty"`
	FindingID     string         `json:"finding_id,omitempty"`
	UserDecision  string         `json:"user_decision,omitempty"` // excluded_by_user
	History       []HistoryEvent `json:"history"`
	Detail        *Detail        `json:"detail,omitempty"`
}

// Baseline is projects/<project>/baseline/<repo>.json.
type Baseline struct {
	Repo        string                    `json:"repo"`
	Entries     map[string]*BaselineEntry `json:"entries"`
	Applied     []string                  `json:"applied_audits"`
	LastAuditID string                    `json:"last_audit_id,omitempty"`
}

func (e *Engine) loadBaseline(project, repo string) (*Baseline, error) {
	b := &Baseline{Repo: repo, Entries: map[string]*BaselineEntry{}}
	if err := readJSON(e.baselinePath(project, repo), b); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if b.Entries == nil {
		b.Entries = map[string]*BaselineEntry{}
	}
	return b, nil
}

func (b *Baseline) applied(id string) bool {
	for _, a := range b.Applied {
		if a == id {
			return true
		}
	}
	return false
}

func (b *Baseline) sortedKeys() []string {
	keys := make([]string, 0, len(b.Entries))
	for k := range b.Entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func absInt(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

// match finds the baseline entry of a merged finding: the same sink anchor first, then the nearest entry of the
// same file and class (same symbol or close line). Entries in claimed are taken already.
func (b *Baseline) match(m *Merged, claimed map[string]bool, exactOnly bool) *BaselineEntry {
	var best *BaselineEntry
	bestRank, bestFixed, bestDist := 99, 2, 1<<30
	for _, k := range b.sortedKeys() {
		en := b.Entries[k]
		if claimed[k] || en.File != m.File || en.VulnClass != m.VulnClass {
			continue
		}
		dist := absInt(en.Line - m.Line)
		rank := 99
		switch {
		case en.Anchor == m.Anchor:
			rank = 0
		case en.Symbol != "" && en.Symbol == m.Symbol:
			rank = 1
		case dist <= BaselineLineDistance:
			rank = 2
		}
		if rank == 99 || (exactOnly && rank != 0) {
			continue
		}
		// the kind of match decides first (an exact anchor beats a fuzzy match, whatever the entry's status); at the
		// same rank an open entry wins over a fixed one, then the nearer line
		fixed := 0
		if en.Status == "fixed" {
			fixed = 1
		}
		if rank < bestRank || (rank == bestRank && (fixed < bestFixed || (fixed == bestFixed && dist < bestDist))) {
			best, bestRank, bestFixed, bestDist = en, rank, fixed, dist
		}
	}
	return best
}

// covered says whether the scope of an audit and its passes looked at a file.
type coverage struct {
	scope   Scope
	changed map[string]bool
	paths   []string // reviewed or partial paths, "." for everything
}

func (c *coverage) covers(file string) bool {
	switch c.scope.Mode {
	case "diff":
		if !c.changed[file] {
			return false
		}
	case "paths":
		ok := false
		for _, p := range c.scope.Paths {
			p = strings.Trim(cleanRel(p), "/")
			if p == "" || p == "." || file == p || strings.HasPrefix(file, p+"/") {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	for _, p := range c.paths {
		if unitContains(p, file) {
			return true
		}
	}
	return false
}

// unitContains says whether a unit or coverage path holds a file: "dir" holds everything below it, "dir/*" the
// files directly in dir, "./*" the files directly in the repository root. "." holds nothing: it would mean the
// whole repository, which no pass is trusted to claim.
func unitContains(p, file string) bool {
	switch {
	case p == "" || p == ".":
		return false
	case file == p:
		return true
	case strings.HasSuffix(p, "/*"):
		dir := strings.TrimSuffix(p, "/*")
		i := strings.LastIndex(file, "/")
		if dir == "." {
			return i < 0
		}
		return i >= 0 && file[:i] == dir
	}
	return strings.HasPrefix(file, p+"/")
}

// pathWithinUnits says whether a coverage path a pass reported lies inside the units it was given.
func pathWithinUnits(path string, units []string) bool {
	if path == "" || path == "." {
		return false
	}
	for _, u := range units {
		if path == u || unitContains(u, path) {
			return true
		}
	}
	return false
}

// anchorPresent reports whether any line of the file still has the anchor's text.
func anchorPresent(f *source.File, anchor string) bool {
	for _, l := range f.Lines {
		if NormalizeLine(l) != "" && AnchorOf(l) == anchor {
			return true
		}
	}
	return false
}

// checkFixed is the mechanical half of the "fixed" decision: the file is gone, or the line is gone from it.
func checkFixed(src *source.Reader, en *BaselineEntry) (fixed bool, reason string) {
	f, why := src.Open(en.File)
	if f == nil {
		if why == source.NotExist {
			return true, "file_missing"
		}
		return false, ""
	}
	if anchorPresent(f, en.Anchor) {
		return false, ""
	}
	return true, "anchor_gone"
}

// unitOverlaps says whether a path lies inside a unit, or the unit lies inside the path (a skipped directory
// that holds the unit). "." stands for the whole repository here.
func unitOverlaps(unit, path string) bool {
	if path == "." || path == "" {
		return true
	}
	if unitContains(unit, path) {
		return true
	}
	dir := strings.TrimSuffix(unit, "/*")
	return dir == path || strings.HasPrefix(dir, path+"/")
}
