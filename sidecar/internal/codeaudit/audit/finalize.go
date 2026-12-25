package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

func (e *Engine) loadVerdicts(project, auditID string) (map[string]*Verdict, error) {
	out := map[string]*Verdict{}
	dirs, err := os.ReadDir(filepath.Join(e.AuditDir(project, auditID), "verify"))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if !d.IsDir() || !shardRe.MatchString(d.Name()) {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(e.shardDir(project, auditID, d.Name()), "verdicts"))
		for _, f := range files {
			var v Verdict
			if strings.HasSuffix(f.Name(), ".json") && readJSON(filepath.Join(e.shardDir(project, auditID, d.Name()), "verdicts", f.Name()), &v) == nil {
				out[v.MergeKey] = &v
			}
		}
	}
	return out, nil
}

// classify applies the policy of the plan: what verification and hit counts make of a finding.
func classify(m *Merged, v *Verdict, effective int) (class, basis, reason string) {
	if !m.DiffRelated {
		return ClassNeedsValidation, "not_in_diff", "the finding has nothing to do with the changed files"
	}
	verdict := "not_run"
	if v != nil {
		verdict = v.Verdict
	}
	switch verdict {
	case "confirmed":
		return ClassConfirmed, "verified", ""
	case "rejected":
		disputed := m.Hits >= DisagreeMinHits && effective > 0 && float64(m.Hits)/float64(effective) >= DisagreeMinFraction
		if disputed {
			return ClassNeedsValidation, "verifier_disagrees", "many passes reported it, the verifier rejected it: " + v.Reason
		}
		return ClassExcluded, "rejected", v.Reason
	}
	if m.Hits >= MultiHitMin {
		return ClassConfirmed, "multi_hit_unverified", ""
	}
	return ClassNeedsValidation, "single_hit", ""
}

// applyVerdict sharpens a merged finding with what the verifier supplied.
func applyVerdict(m *Merged, v *Verdict) {
	if v == nil || v.Verdict != "confirmed" {
		return
	}
	if v.Severity != nil {
		m.Severity = v.Severity.Overall
	}
	if r := v.Refined; r != nil {
		if r.Title != "" {
			m.Title = r.Title
		}
		if r.Description != "" {
			m.Description = r.Description
		}
		if len(r.Trace) > 0 {
			m.Trace = r.Trace
		}
		if r.Remediation != "" {
			m.Remediation = r.Remediation
		}
	}
}

func (e *Engine) buildCoverage(project, auditID string, a *Audit) *coverage {
	c := &coverage{scope: a.Config.Scope, changed: map[string]bool{}}
	for _, f := range a.Config.Scope.ChangedFiles {
		c.changed[f] = true
	}
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			c.paths = append(c.paths, p)
		}
	}
	for _, pp := range a.Plan.Passes {
		dir := e.passDir(project, auditID, pp.PassID)
		ps, err := e.loadPassState(dir)
		if err != nil {
			continue
		}
		// Only module passes vouch for files, and only for files inside the units they were given: a class or
		// global pass reads across the repository without reading all of it, and a path like "." claims too much.
		if pp.Kind != "module" {
			continue
		}
		var cf CoverageFile
		_ = readJSON(filepath.Join(dir, "coverage.json"), &cf)
		skipped := map[string]bool{}
		for _, en := range cf.Entries {
			switch en.Status {
			case "reviewed", "partial":
				if pathWithinUnits(en.Path, pp.Units) {
					add(en.Path)
				}
			case "skipped":
				skipped[en.Path] = true
			}
		}
		// A module pass that finished ("done", not "partial") covers the units it was given, unless it said it
		// skipped the unit or anything inside it. Partial passes only vouch for the paths they listed.
		if e.effectiveStatus(ps) == PassDone {
			for _, u := range pp.Units {
				if !anySkippedWithin(skipped, u) {
					add(u)
				}
			}
		}
	}
	sort.Strings(c.paths)
	return c
}

// Finalize classifies the merged findings, brings the baseline up to date, writes the publish queue and the
// bundle, and ends the audit. It can be repeated: the result is read back once it exists.
func (e *Engine) Finalize(project, auditID string) (*Result, error) {
	// Claim finalization under the audit lock: from here on Stop and Fail refuse, and a stopped or failed audit
	// is never finalized.
	a, err := e.mutateAudit(project, auditID, func(x *Audit) error {
		switch x.Stage {
		case StageVerifying:
			e.setStage(x, StageFinalizing)
		case StageFinalizing, StagePublishing, StageComplete:
		default:
			return errf("audit %s is in stage %s; merge it first", auditID, x.Stage)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Writers that passed their stage check before the claim above hold a shard lock: wait for them, so every
	// verdict that was accepted is on disk before the result reads them. Later writers see "finalizing" and refuse.
	shards, err := e.listShards(project, auditID)
	if err != nil {
		return nil, err
	}
	for _, sh := range shards {
		if err := e.withShard(project, auditID, sh.ShardID, func() error { return nil }); err != nil {
			return nil, err
		}
	}
	var res *Result
	err = store.WithFileLock(e.baselinePath(project, a.Repo), func() error {
		rpath := filepath.Join(e.AuditDir(project, auditID), "result.json")
		var stored Result
		if err := readJSON(rpath, &stored); err == nil {
			res = &stored
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		b, err := e.loadBaseline(project, a.Repo)
		if err != nil {
			return err
		}
		if res == nil {
			if res, err = e.computeResult(project, a, b); err != nil {
				return err
			}
			if err := writeJSON(rpath, res); err != nil {
				return err
			}
		}
		if !b.applied(auditID) {
			e.applyBaseline(a, b, res)
			if err := writeJSON(e.baselinePath(project, a.Repo), b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if _, err := e.ensurePublishQueue(project, a, res); err != nil {
		return nil, err
	}
	if err := e.writeBundle(project, a, res); err != nil {
		return nil, err
	}
	pending, err := e.publishPending(project, auditID)
	if err != nil {
		return nil, err
	}
	_, err = e.mutateAudit(project, auditID, func(x *Audit) error {
		x.Counts = res.Counts
		x.Counts.PassesDone, x.Counts.PassesFailed = e.countPasses(project, auditID, x)
		// Only this call's own claim moves on: a repeated Finalize must not pull an audit back from complete
		// when the last acknowledgement raced with it.
		if x.Stage != StageFinalizing {
			return nil
		}
		if pending > 0 {
			e.setStage(x, StagePublishing)
		} else {
			e.setStage(x, StageComplete)
		}
		return nil
	})
	return res, err
}

func (e *Engine) computeResult(project string, a *Audit, b *Baseline) (*Result, error) {
	mf, err := e.LoadMerged(project, a.AuditID)
	if err != nil {
		return nil, err
	}
	verdicts, err := e.loadVerdicts(project, a.AuditID)
	if err != nil {
		return nil, err
	}
	res := &Result{AuditID: a.AuditID, FinalizedAt: e.ts(), Items: []ResultItem{}, Fixed: []FixedItem{}, NotRedetected: []NotRedetected{}}
	claimed := map[string]bool{}
	taken := map[string]bool{} // stable keys in use: the baseline's and the ones this audit hands out
	for k := range b.Entries {
		taken[k] = true
	}
	for i := range mf.Items {
		m := mf.Items[i]
		v := verdicts[m.MergeKey]
		class, basis, reason := classify(&m, v, mf.Effective)
		applyVerdict(&m, v)
		it := ResultItem{MergeKey: m.MergeKey, StableKey: m.MergeKey, Class: class, Basis: basis, Reason: reason, Hits: m.Hits, Passes: m.Passes,
			Verdict: "not_run", Merged: &m, Verification: v}
		if v != nil {
			it.Verdict = v.Verdict
		}
		res.Items = append(res.Items, it)
	}
	// Findings with the very same sink claim their baseline entries first: a finding that merely sits near an
	// entry (and ranks higher) must not take the identity of the unchanged finding next to it.
	matched := make([]*BaselineEntry, len(res.Items))
	for pass := 0; pass < 2; pass++ {
		for i := range res.Items {
			it := &res.Items[i]
			if it.Class == ClassExcluded || matched[i] != nil {
				continue
			}
			if en := b.match(it.Merged, claimed, pass == 0); en != nil {
				claimed[en.StableKey] = true
				matched[i] = en
			}
		}
	}
	for i := range res.Items {
		it := &res.Items[i]
		if it.Class == ClassExcluded {
			continue
		}
		if en := matched[i]; en != nil {
			it.StableKey = en.StableKey
			if en.UserDecision == "excluded_by_user" {
				it.Suppressed = true
			}
			if it.Class == ClassConfirmed {
				if en.Status == "fixed" {
					it.BaselineStatus, it.Reopened = BaselineReopened, true
				} else {
					it.BaselineStatus = BaselineStillPresent
					it.ContentChanged = contentChanged(en, it.Merged)
				}
			}
		} else {
			// A new finding takes its merge key as stable key, unless the baseline or this audit already uses
			// that key: the occurrence number of a repeated line can drift between audits.
			for n := 1; taken[it.StableKey]; n++ {
				it.StableKey = saltedKey(it.MergeKey, a.AuditID, n)
			}
			if it.Class == ClassConfirmed {
				it.BaselineStatus = BaselineNew
			}
		}
		taken[it.StableKey] = true
	}
	// What the baseline had and this audit did not report.
	src, serr := source.New(a.Target)
	cov := e.buildCoverage(project, a.AuditID, a)
	for _, k := range b.sortedKeys() {
		en := b.Entries[k]
		if claimed[k] || en.Status != "open" || !cov.covers(en.File) || serr != nil {
			continue
		}
		if fixed, why := checkFixed(src, en); fixed {
			res.Fixed = append(res.Fixed, FixedItem{StableKey: k, File: en.File, Title: en.Title, Reason: why, Suppressed: en.UserDecision == "excluded_by_user"})
		} else {
			res.NotRedetected = append(res.NotRedetected, NotRedetected{StableKey: k, File: en.File, Title: en.Title})
		}
	}
	for _, it := range res.Items {
		switch it.Class {
		case ClassConfirmed:
			res.Counts.Confirmed++
			switch it.BaselineStatus {
			case BaselineNew, BaselineReopened:
				if !it.Suppressed { // the user excluded it: the baseline keeps its history, the counts do not advertise it
					res.Counts.New++
				}
			case BaselineStillPresent:
				res.Counts.StillPresent++
			}
		case ClassNeedsValidation:
			res.Counts.NeedsValidation++
		case ClassExcluded:
			res.Counts.Excluded++
		}
		if it.Verdict != "not_run" {
			res.Counts.Verified++
		}
	}
	res.Counts.Fixed = len(res.Fixed)
	res.Counts.Candidates, res.Counts.Merged = a.Counts.Candidates, len(res.Items)
	return res, nil
}

func saltedKey(mergeKey, auditID string, n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", mergeKey, auditID, n)))
	return "m-" + hex.EncodeToString(sum[:8])
}

func ref(a *Audit, at string) AuditRef {
	return AuditRef{AuditID: a.AuditID, Commit: a.Config.SourceRef.Commit, At: at}
}

func lastHistory(en *BaselineEntry, auditID string) bool {
	return len(en.History) > 0 && en.History[len(en.History)-1].AuditID == auditID
}

// applyBaseline writes an audit's result into the baseline. The caller holds the baseline lock.
func (e *Engine) applyBaseline(a *Audit, b *Baseline, res *Result) {
	at := res.FinalizedAt
	for _, it := range res.Items {
		if it.Class != ClassConfirmed || it.Merged == nil {
			continue
		}
		m := it.Merged
		en := b.Entries[it.StableKey]
		event := it.BaselineStatus
		if en == nil {
			en = &BaselineEntry{StableKey: it.StableKey, FirstSeen: ref(a, at), History: []HistoryEvent{}}
			b.Entries[it.StableKey] = en
		}
		en.File, en.Line, en.VulnClass, en.Anchor, en.Symbol = m.File, m.Line, m.VulnClass, m.Anchor, m.Symbol
		en.Title, en.Severity, en.Hits, en.Passes = m.Title, m.Severity, m.Hits, m.Passes
		en.Status, en.NotRedetected, en.FixedAt, en.LastSeen = "open", false, nil, ref(a, at)
		if it.Reopened {
			en.Reopened = true
		}
		dm := *m
		en.Detail = &Detail{Merged: dm, Basis: it.Basis, Verification: it.Verification}
		if !lastHistory(en, a.AuditID) {
			en.History = append(en.History, HistoryEvent{AuditID: a.AuditID, At: at, Event: event, Hits: m.Hits, Passes: m.Passes})
		}
	}
	for _, f := range res.Fixed {
		en := b.Entries[f.StableKey]
		if en == nil || en.Status == "fixed" {
			continue
		}
		r := ref(a, at)
		en.Status, en.FixedAt, en.NotRedetected = "fixed", &r, false
		if !lastHistory(en, a.AuditID) {
			en.History = append(en.History, HistoryEvent{AuditID: a.AuditID, At: at, Event: BaselineFixed})
		}
	}
	for _, n := range res.NotRedetected {
		if en := b.Entries[n.StableKey]; en != nil {
			en.NotRedetected = true
		}
	}
	b.LastAuditID = a.AuditID
	// Never trimmed: an old audit that is still callable must not be applied a second time.
	b.Applied = append(b.Applied, a.AuditID)
}

// SetDecision records the user's decision about a baseline entry ("excluded_by_user" or "" to clear it).
func (e *Engine) SetDecision(project, repo, stableKey, decision string) error {
	if decision != "" && decision != "excluded_by_user" {
		return errf("decision must be excluded_by_user or empty")
	}
	if !store.ValidRepo(repo) {
		return errf("repo %q is not a valid repository name", repo)
	}
	return store.WithFileLock(e.baselinePath(project, repo), func() error {
		b, err := e.loadBaseline(project, repo)
		if err != nil {
			return err
		}
		en := b.Entries[stableKey]
		if en == nil {
			return errf("no baseline entry %s in %s", stableKey, repo)
		}
		en.UserDecision = decision
		return writeJSON(e.baselinePath(project, repo), b)
	})
}

// anySkippedWithin says whether a skipped path is the unit or lies inside it (or the unit lies inside it).
func anySkippedWithin(skipped map[string]bool, unit string) bool {
	for p := range skipped {
		if p == unit || unitOverlaps(unit, p) {
			return true
		}
	}
	return false
}

// contentChanged says whether what a publisher shows of a finding differs from the baseline's last picture of it.
func contentChanged(en *BaselineEntry, m *Merged) bool {
	if en.File != m.File || en.Line != m.Line || en.Title != m.Title || en.Severity != m.Severity {
		return true
	}
	if en.Detail == nil {
		return true
	}
	old := &en.Detail.Merged
	return old.Description != m.Description || old.Remediation != m.Remediation || old.RootCause != m.RootCause
}
