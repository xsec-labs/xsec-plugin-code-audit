package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

// AuditView is audit_get: the audit, its passes and shards, and the result when there is one.
type AuditView struct {
	Audit  *Audit        `json:"audit"`
	Passes []PassView    `json:"passes"`
	Shards []Shard       `json:"shards"`
	Result *ResultCounts `json:"result,omitempty"`
}

// ResultCounts is the part of a result a list needs.
type ResultCounts struct {
	FinalizedAt   string `json:"finalized_at"`
	Counts        Counts `json:"counts"`
	Fixed         int    `json:"fixed"`
	NotRedetected int    `json:"not_redetected"`
}

// GetAudit reads one audit with live pass state.
func (e *Engine) GetAudit(project, auditID string) (*AuditView, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, err
	}
	v := &AuditView{Audit: a, Passes: []PassView{}}
	for _, pp := range a.Plan.Passes {
		pv, err := e.PassStatus(project, auditID, pp.PassID)
		if err != nil {
			return nil, err
		}
		v.Passes = append(v.Passes, *pv)
	}
	v.Shards, _ = e.listShards(project, auditID)
	var res Result
	if readJSON(filepath.Join(e.AuditDir(project, auditID), "result.json"), &res) == nil {
		v.Result = &ResultCounts{FinalizedAt: res.FinalizedAt, Counts: res.Counts, Fixed: len(res.Fixed), NotRedetected: len(res.NotRedetected)}
	}
	return v, nil
}

// VulnRow is one line of vuln_list.
type VulnRow struct {
	StableKey      string `json:"stable_key"`
	Repo           string `json:"repo"`
	Title          string `json:"title"`
	File           string `json:"file"`
	Line           int    `json:"line"`
	VulnClass      string `json:"vuln_class"`
	Severity       string `json:"severity"`
	Hits           int    `json:"hits"`
	Passes         int    `json:"passes"`
	HitsText       string `json:"hits_text"`
	BaselineStatus string `json:"baseline_status"` // new | still_present | fixed
	NotRedetected  bool   `json:"not_redetected,omitempty"`
	FindingID      string `json:"finding_id,omitempty"`
	UserDecision   string `json:"user_decision,omitempty"`
	FirstSeen      string `json:"first_seen_audit"`
	LastSeen       string `json:"last_seen_audit"`
}

func entryStatus(b *Baseline, en *BaselineEntry) string {
	if en.Status == "fixed" {
		return BaselineFixed
	}
	if en.LastSeen.AuditID == b.LastAuditID {
		if en.FirstSeen.AuditID == en.LastSeen.AuditID {
			return BaselineNew
		}
		if n := len(en.History); n > 0 && en.History[n-1].Event == BaselineReopened {
			return BaselineNew
		}
	}
	return BaselineStillPresent
}

func rowOf(b *Baseline, en *BaselineEntry) VulnRow {
	return VulnRow{StableKey: en.StableKey, Repo: b.Repo, Title: en.Title, File: en.File, Line: en.Line, VulnClass: en.VulnClass, Severity: en.Severity,
		Hits: en.Hits, Passes: en.Passes, HitsText: fmt.Sprintf("%d/%d", en.Hits, en.Passes), BaselineStatus: entryStatus(b, en),
		NotRedetected: en.NotRedetected, FindingID: en.FindingID, UserDecision: en.UserDecision, FirstSeen: en.FirstSeen.AuditID, LastSeen: en.LastSeen.AuditID}
}

func (e *Engine) projectBaselines(project, repo string) ([]*Baseline, error) {
	dir := filepath.Join(e.Store.Root(), "projects", store.SafeProject(project), "baseline")
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Baseline
	for _, d := range ents {
		name := strings.TrimSuffix(d.Name(), ".json")
		if d.IsDir() || name == d.Name() || (repo != "" && name != repo) {
			continue
		}
		b, err := e.loadBaseline(project, name)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// VulnFilter narrows vuln_list.
type VulnFilter struct {
	Repo     string
	Baseline string // new | still_present | fixed | "" or all
	Severity string
	Query    string
	Limit    int
	Offset   int
}

// ListVulns lists the project's baseline, most severe and newest first.
func (e *Engine) ListVulns(project string, f VulnFilter) ([]VulnRow, int, error) {
	bs, err := e.projectBaselines(project, f.Repo)
	if err != nil {
		return nil, 0, err
	}
	q := strings.ToLower(f.Query)
	rows := []VulnRow{}
	for _, b := range bs {
		for _, k := range b.sortedKeys() {
			en := b.Entries[k]
			r := rowOf(b, en)
			if f.Baseline != "" && f.Baseline != "all" && r.BaselineStatus != f.Baseline {
				continue
			}
			if f.Severity != "" && en.Severity != f.Severity {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(en.Title+" "+en.File+" "+en.VulnClass+" "+en.StableKey), q) {
				continue
			}
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if (rows[i].BaselineStatus == BaselineFixed) != (rows[j].BaselineStatus == BaselineFixed) {
			return rows[j].BaselineStatus == BaselineFixed
		}
		if severityRank[rows[i].Severity] != severityRank[rows[j].Severity] {
			return severityRank[rows[i].Severity] > severityRank[rows[j].Severity]
		}
		return rows[i].LastSeen > rows[j].LastSeen
	})
	total := len(rows)
	if f.Limit <= 0 {
		f.Limit = 200
	}
	if f.Offset > total {
		f.Offset = total
	}
	end := f.Offset + f.Limit
	if end > total {
		end = total
	}
	return rows[f.Offset:end], total, nil
}

// VulnDetail is vuln_get.
type VulnDetail struct {
	VulnRow
	Entry *BaselineEntry `json:"entry"`
}

func (e *Engine) findEntry(project, stableKey string) (*Baseline, *BaselineEntry, error) {
	bs, err := e.projectBaselines(project, "")
	if err != nil {
		return nil, nil, err
	}
	for _, b := range bs {
		if en := b.Entries[stableKey]; en != nil {
			return b, en, nil
		}
	}
	return nil, nil, errf("no vulnerability %s in this project", stableKey)
}

// GetVuln returns the whole baseline entry.
func (e *Engine) GetVuln(project, stableKey string) (*VulnDetail, error) {
	b, en, err := e.findEntry(project, stableKey)
	if err != nil {
		return nil, err
	}
	return &VulnDetail{VulnRow: rowOf(b, en), Entry: en}, nil
}

// EvidencePack is what an "@ reference" carries into a foreground conversation.
type EvidencePack struct {
	StableKey      string          `json:"stable_key"`
	FindingID      string          `json:"finding_id,omitempty"`
	Title          string          `json:"title"`
	VulnClass      string          `json:"vuln_class"`
	Severity       string          `json:"severity"`
	Hits           int             `json:"hits"`
	Passes         int             `json:"passes"`
	BaselineStatus string          `json:"baseline_status"`
	FirstSeen      AuditRef        `json:"first_seen"`
	Location       PackLocation    `json:"location"`
	Snapshot       PackSnapshot    `json:"snapshot"`
	Trace          []Step          `json:"trace"`
	RootCause      string          `json:"root_cause,omitempty"`
	Verification   json.RawMessage `json:"verification,omitempty"`
	Remediation    string          `json:"remediation,omitempty"`
	Target         string          `json:"target"`
	Commit         string          `json:"commit,omitempty"`
	Markdown       string          `json:"markdown"`
	Truncated      bool            `json:"truncated,omitempty"`
}

// PackLocation is where the finding is.
type PackLocation struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol,omitempty"`
}

// PackSnapshot is the frozen source around the sink and whether the file changed since.
type PackSnapshot struct {
	StartLine int      `json:"start_line"`
	Lines     []string `json:"lines"`
	SHA256    string   `json:"file_sha256"`
	Stale     bool     `json:"stale"`
}

// EvidencePack builds the pack of one baseline entry. target is where the repository is checked out now.
func (e *Engine) EvidencePack(project, stableKey string) (*EvidencePack, error) {
	b, en, err := e.findEntry(project, stableKey)
	if err != nil {
		return nil, err
	}
	if en.Detail == nil {
		return nil, errf("vulnerability %s has no stored detail", stableKey)
	}
	m := en.Detail.Merged
	target := ""
	if last, err := e.LoadAudit(project, en.LastSeen.AuditID); err == nil {
		target = last.Target
	}
	p := &EvidencePack{StableKey: stableKey, FindingID: en.FindingID, Title: en.Title, VulnClass: en.VulnClass, Severity: en.Severity,
		Hits: en.Hits, Passes: en.Passes, BaselineStatus: entryStatus(b, en), FirstSeen: en.FirstSeen,
		Location: PackLocation{File: en.File, Line: en.Line, Symbol: en.Symbol}, Trace: m.Trace, RootCause: m.RootCause,
		Remediation: m.Remediation, Target: target, Commit: en.LastSeen.Commit,
		Snapshot: PackSnapshot{StartLine: m.Sink.Snippet.StartLine, Lines: m.Sink.Snippet.Lines, SHA256: m.Sink.SHA256}}
	if en.Detail.Verification != nil {
		p.Verification, _ = json.Marshal(map[string]any{"verdict": en.Detail.Verification.Verdict, "reachability": en.Detail.Verification.Reachability, "reason": en.Detail.Verification.Reason})
	}
	if target != "" {
		if src, err := source.New(target); err == nil {
			// a file that is gone (or cannot be read) is not a verified unchanged snapshot
			if f, _ := src.Open(en.File); f == nil || f.SHA256 != m.Sink.SHA256 {
				p.Snapshot.Stale = true
			}
		}
	}
	if p.Trace == nil {
		p.Trace = []Step{}
	}
	md := renderMarkdown(en.Title, &m, en.Detail.Basis, en.Detail.Verification, true)
	if p.Snapshot.Stale {
		md += "\n> 注意：该文件在审计之后改动过，复现前先重新核对触发点。\n"
	}
	// The budget covers the whole serialized pack: the structured fields may take half of it (dropping frozen
	// snippets of the trace from the end, then trace steps), the Markdown gets the rest.
	size := func() int { raw, _ := json.Marshal(p); return len(raw) }
	p.Trace = append([]Step{}, p.Trace...)
	for i := len(p.Trace) - 1; i >= 0 && size() > EvidencePackBytes/2; i-- {
		if len(p.Trace[i].Snippet.Lines) > 0 {
			p.Trace[i].Snippet.Lines, p.Truncated = nil, true
		}
	}
	for len(p.Trace) > 1 && size() > EvidencePackBytes/2 {
		p.Trace, p.Truncated = p.Trace[:len(p.Trace)-1], true
	}
	room := EvidencePackBytes - size() - 64
	if room < 1024 {
		room = 1024
	}
	if len(md) > room {
		md, p.Truncated = truncateUTF8(md, room), true
	}
	p.Markdown = md
	return p, nil
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !validTail(s) {
		s = s[:len(s)-1]
	}
	return s + "\n…（已截断）"
}

func validTail(s string) bool {
	r := []rune(s[max(0, len(s)-4):])
	return len(r) == 0 || r[len(r)-1] != '�'
}
