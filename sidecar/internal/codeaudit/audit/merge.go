package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

var (
	severityRank   = map[string]int{"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	confidenceRank = map[string]int{"low": 0, "medium": 1, "high": 2}
)

// MergeResult is what Merge returns to the host.
type MergeResult struct {
	AuditID    string  `json:"audit_id"`
	Candidates int     `json:"candidates"`
	Merged     int     `json:"merged"`
	Effective  int     `json:"effective_passes"`
	Planned    int     `json:"planned_passes"`
	Shards     []Shard `json:"shards"`
	NotVerify  int     `json:"not_verified"`
}

type memberRef struct {
	passID string
	c      Candidate
}

// MergeKey is the id of a merged finding: file, class, the anchor of the sink line and the occurrence of that
// anchor in the file. The line number is not part of it, so code that moves does not become a new finding.
func MergeKey(repo, file, class, anchor string, occurrence int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d", repo, file, class, anchor, occurrence)))
	return "m-" + hex.EncodeToString(sum[:8])
}

func (e *Engine) loadPassCandidates(project, auditID string, a *Audit) ([]memberRef, int, error) {
	var out []memberRef
	effective, started := 0, 0
	for _, pp := range a.Plan.Passes {
		dir := e.passDir(project, auditID, pp.PassID)
		var ps *PassState
		var cf CandidateFile
		var cerr error
		// read under the pass lock: a write in flight finishes first, and later writers see stage merging
		err := e.withPass(project, auditID, pp.PassID, func(string) error {
			var err error
			if ps, err = e.loadPassState(dir); err != nil {
				return err
			}
			cerr = readJSON(filepath.Join(dir, "candidates.json"), &cf)
			return nil
		})
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		started++
		finished := false
		if st := e.effectiveStatus(ps); st == PassDone || st == PassPartial {
			effective++
			finished = true
		}
		if cerr != nil {
			if errors.Is(cerr, os.ErrNotExist) {
				continue
			}
			return nil, 0, cerr
		}
		// a pass that failed or was lost but did report candidates counts in the denominator too, so hits never
		// exceed the number of passes
		if len(cf.Candidates) > 0 && !finished {
			effective++
		}
		for _, c := range cf.Candidates {
			out = append(out, memberRef{passID: pp.PassID, c: c})
		}
	}
	if started == 0 {
		return nil, 0, errf("no pass of audit %s has started", auditID)
	}
	return out, effective, nil
}

func memberLess(a, b memberRef) bool {
	if a.c.File != b.c.File {
		return a.c.File < b.c.File
	}
	if a.c.VulnClass != b.c.VulnClass {
		return a.c.VulnClass < b.c.VulnClass
	}
	if a.c.Line != b.c.Line {
		return a.c.Line < b.c.Line
	}
	if a.passID != b.passID {
		return a.passID < b.passID
	}
	return a.c.LocalID < b.c.LocalID
}

// clusterMembers groups the candidates by (file, class) and then by proximity of the sink line (single linkage:
// a candidate joins the cluster when its line is within MergeLineDistance of the end of any member's range).
func clusterMembers(all []memberRef) [][]memberRef {
	sort.SliceStable(all, func(i, j int) bool { return memberLess(all[i], all[j]) })
	var out [][]memberRef
	i := 0
	for i < len(all) {
		j := i
		for j < len(all) && all[j].c.File == all[i].c.File && all[j].c.VulnClass == all[i].c.VulnClass {
			j++
		}
		var cur []memberRef
		reach := 0
		for _, m := range all[i:j] {
			if len(cur) > 0 && m.c.Line > reach {
				out = append(out, cur)
				cur, reach = nil, 0
			}
			cur = append(cur, m)
			end := m.c.Line
			if m.c.LineEnd > end {
				end = m.c.LineEnd
			}
			if end+MergeLineDistance > reach {
				reach = end + MergeLineDistance
			}
		}
		out = append(out, cur)
		i = j
	}
	return out
}

func better(a, b memberRef) bool {
	if confidenceRank[a.c.Confidence] != confidenceRank[b.c.Confidence] {
		return confidenceRank[a.c.Confidence] > confidenceRank[b.c.Confidence]
	}
	if len(a.c.Trace) != len(b.c.Trace) {
		return len(a.c.Trace) > len(b.c.Trace)
	}
	if severityRank[a.c.Severity] != severityRank[b.c.Severity] {
		return severityRank[a.c.Severity] > severityRank[b.c.Severity]
	}
	if a.passID != b.passID {
		return a.passID < b.passID
	}
	return a.c.LocalID < b.c.LocalID
}

func buildMerged(repo string, cl []memberRef, effective, planned int, scope Scope) Merged {
	base := cl[0]
	counts := map[string]int{}
	firstLine := map[string]int{}
	passSet := map[string]bool{}
	for _, m := range cl {
		if better(m, base) {
			base = m
		}
		counts[m.c.Anchor]++
		if l, ok := firstLine[m.c.Anchor]; !ok || m.c.Line < l {
			firstLine[m.c.Anchor] = m.c.Line
		}
		passSet[m.passID] = true
	}
	rep := ""
	for a, n := range counts {
		if rep == "" || n > counts[rep] || (n == counts[rep] && (firstLine[a] < firstLine[rep] || (firstLine[a] == firstLine[rep] && a < rep))) {
			rep = a
		}
	}
	m := Merged{
		File: base.c.File, Line: firstLine[rep], LineEnd: base.c.LineEnd, Symbol: base.c.Symbol, VulnClass: base.c.VulnClass, Anchor: rep,
		Title: base.c.Title, Description: base.c.Description, Severity: base.c.Severity, Confidence: base.c.Confidence,
		Trace: base.c.Trace, Evidence: base.c.Evidence, Sink: base.c.Sink, RootCause: base.c.RootCause, Conditions: base.c.Conditions,
		Remediation: base.c.Remediation, CWE: base.c.CWE, Passes: effective, PassesPlan: planned,
	}
	for _, mm := range cl {
		if mm.c.Anchor == rep && mm.c.Line == m.Line {
			m.Sink = mm.c.Sink
			m.LineEnd = mm.c.LineEnd // the range belongs to the candidate that supplies the sink
			break
		}
	}
	if m.LineEnd < m.Line {
		m.LineEnd = m.Line
	}
	for p := range passSet {
		m.HitPasses = append(m.HitPasses, p)
	}
	sort.Strings(m.HitPasses)
	m.Hits = len(m.HitPasses)
	m.Variants = []Variant{}
	seen := map[string]bool{base.passID: true}
	for _, mm := range cl {
		if seen[mm.passID] || len(m.Variants) >= 5 {
			continue
		}
		seen[mm.passID] = true
		m.Variants = append(m.Variants, Variant{PassID: mm.passID, Title: mm.c.Title, Description: mm.c.Description, Severity: mm.c.Severity, Line: mm.c.Line})
	}
	m.DiffRelated = true
	if scope.Mode == "diff" {
		changed := map[string]bool{}
		for _, f := range scope.ChangedFiles {
			changed[f] = true
		}
		// any member of the cluster may carry the connection to the diff, not only the one picked as the base
		m.DiffRelated = changed[m.File]
		for _, mm := range cl {
			for _, s := range append(append([]Step{}, mm.c.Trace...), mm.c.Evidence...) {
				if changed[s.File] {
					m.DiffRelated = true
				}
			}
		}
	}
	frac := 0.0
	if effective > 0 {
		frac = float64(m.Hits) / float64(effective)
	}
	m.Priority = frac*100 + float64(severityRank[m.Severity])*10 + float64(confidenceRank[m.Confidence])*3
	if !m.DiffRelated {
		m.Priority -= 1000
	}
	return m
}

// Merge combines the candidates of all passes by fingerprint, picks what to verify and creates the verification
// shards. It is deterministic and safe to repeat until verification starts; afterwards it returns what it made.
func (e *Engine) Merge(project, auditID string) (*MergeResult, error) {
	var res *MergeResult
	_, err := e.mutateAudit(project, auditID, func(a *Audit) error {
		mpath := filepath.Join(e.AuditDir(project, auditID), "merged.json")
		switch a.Stage {
		case StageVerifying, StageFinalizing, StagePublishing, StageComplete:
			var mf MergedFile
			if err := readJSON(mpath, &mf); err != nil {
				return err
			}
			res = &MergeResult{AuditID: auditID, Candidates: mf.Candidates, Merged: len(mf.Items), Effective: mf.Effective, Planned: mf.Planned}
			res.Shards, _ = e.listShards(project, auditID)
			return nil
		case StageHunting, StageMerging, StagePlanned:
		default:
			return errf("audit %s is %s and cannot be merged", auditID, a.Stage)
		}
		prevStage := a.Stage
		e.setStage(a, StageMerging)
		// persist the stage now: writers check it under their pass lock, so a candidate that arrives after the
		// read below is refused instead of being lost
		if err := writeJSON(e.auditPath(project, auditID), a); err != nil {
			return err
		}
		members, effective, err := e.loadPassCandidates(project, auditID, a)
		if err != nil {
			// nothing was merged: put the stage back so passes can still start
			e.setStage(a, prevStage)
			if werr := writeJSON(e.auditPath(project, auditID), a); werr != nil {
				return werr
			}
			return err
		}
		clusters := clusterMembers(members)
		occ := map[string]int{}
		var items []Merged
		for _, cl := range clusters {
			m := buildMerged(a.Repo, cl, effective, len(a.Plan.Passes), a.Config.Scope)
			ok := fmt.Sprintf("%s|%s|%s", m.File, m.VulnClass, m.Anchor)
			m.MergeKey = MergeKey(a.Repo, m.File, m.VulnClass, m.Anchor, occ[ok])
			occ[ok]++
			items = append(items, m)
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Priority != items[j].Priority {
				return items[i].Priority > items[j].Priority
			}
			return items[i].MergeKey < items[j].MergeKey
		})
		limit := a.Config.VerifyLimit
		var shards []Shard
		for i := range items {
			if i >= limit {
				break
			}
			if i%ShardSize == 0 {
				shards = append(shards, Shard{ShardID: fmt.Sprintf("s%02d", len(shards)+1), MergeKeys: []string{}, Status: "pending"})
			}
			sh := &shards[len(shards)-1]
			sh.MergeKeys = append(sh.MergeKeys, items[i].MergeKey)
			items[i].ShardID = sh.ShardID
		}
		for i := range shards {
			shards[i].Prompt = renderShardPrompt(a, &shards[i])
			dir := filepath.Join(e.AuditDir(project, auditID), "verify", shards[i].ShardID)
			if err := os.MkdirAll(filepath.Join(dir, "verdicts"), 0o700); err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(dir, "shard.json"), &shards[i]); err != nil {
				return err
			}
		}
		if items == nil {
			items = []Merged{}
		}
		mf := MergedFile{AuditID: auditID, MergedAt: e.ts(), Effective: effective, Planned: len(a.Plan.Passes), Candidates: len(members), Items: items}
		if err := writeJSON(mpath, &mf); err != nil {
			return err
		}
		a.Counts.Candidates, a.Counts.Merged = len(members), len(items)
		a.Counts.PassesDone, a.Counts.PassesFailed = e.countPasses(project, auditID, a)
		e.setStage(a, StageVerifying)
		res = &MergeResult{AuditID: auditID, Candidates: len(members), Merged: len(items), Effective: effective, Planned: len(a.Plan.Passes), Shards: shards}
		if len(items) > limit {
			res.NotVerify = len(items) - limit
		}
		return nil
	})
	if res != nil && res.Shards == nil {
		res.Shards = []Shard{}
	}
	return res, err
}

func (e *Engine) countPasses(project, auditID string, a *Audit) (done, failed int) {
	for _, pp := range a.Plan.Passes {
		ps, err := e.loadPassState(e.passDir(project, auditID, pp.PassID))
		if err != nil {
			continue
		}
		switch e.effectiveStatus(ps) {
		case PassDone, PassPartial:
			done++
		case PassFailed, PassLost:
			failed++
		}
	}
	return
}

func (e *Engine) listShards(project, auditID string) ([]Shard, error) {
	dirs, err := os.ReadDir(filepath.Join(e.AuditDir(project, auditID), "verify"))
	if errors.Is(err, os.ErrNotExist) {
		return []Shard{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Shard{}
	for _, d := range dirs {
		var sh Shard
		if d.IsDir() && shardRe.MatchString(d.Name()) && readJSON(filepath.Join(e.AuditDir(project, auditID), "verify", d.Name(), "shard.json"), &sh) == nil {
			out = append(out, sh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ShardID < out[j].ShardID })
	return out, nil
}

// LoadMerged reads merged.json.
func (e *Engine) LoadMerged(project, auditID string) (*MergedFile, error) {
	var mf MergedFile
	if err := readJSON(filepath.Join(e.AuditDir(project, auditID), "merged.json"), &mf); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errf("audit %s has not been merged yet", auditID)
		}
		return nil, err
	}
	return &mf, nil
}
