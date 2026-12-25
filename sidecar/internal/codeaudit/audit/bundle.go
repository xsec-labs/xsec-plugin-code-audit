package audit

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Bundle files, fixed names under audits/<project>/<audit>/bundle/.
const (
	BundleSummary         = "summary.json"
	BundleNeedsValidation = "needs-validation.json"
	BundleExcluded        = "excluded.json"
	BundleCoverage        = "coverage.json"
	BundleReport          = "REPORT.md"
)

// BundleDir is where Finalize writes the files the host moves into the project.
func (e *Engine) BundleDir(project, auditID string) string {
	return filepath.Join(e.AuditDir(project, auditID), "bundle")
}

type passSummary struct {
	PassID     string   `json:"pass_id"`
	Kind       string   `json:"kind"`
	Units      []string `json:"units"`
	Focus      []string `json:"focus_classes"`
	Seed       int      `json:"seed"`
	Status     string   `json:"status"`
	Attempt    int      `json:"attempt"`
	Candidates int      `json:"candidates"`
	StartedAt  string   `json:"started_at,omitempty"`
	FinishedAt string   `json:"finished_at,omitempty"`
	Summary    string   `json:"summary,omitempty"`
}

type listItem struct {
	StableKey   string `json:"stable_key"`
	MergeKey    string `json:"merge_key"`
	Title       string `json:"title"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	VulnClass   string `json:"vuln_class"`
	Severity    string `json:"severity"`
	Hits        int    `json:"hits"`
	Passes      int    `json:"passes"`
	Basis       string `json:"basis"`
	Reason      string `json:"reason,omitempty"`
	Description string `json:"description"`
	Verdict     string `json:"verdict"`
}

type coveragePass struct {
	PassID string `json:"pass_id"`
	Status string `json:"status"`
}

type coverageUnit struct {
	Unit   string         `json:"unit"`
	Passes []coveragePass `json:"passes"`
}

type coverageCount struct {
	Path     string `json:"path"`
	Reviewed int    `json:"reviewed"`
	Partial  int    `json:"partial"`
	Skipped  int    `json:"skipped"`
}

func (e *Engine) writeBundle(project string, a *Audit, res *Result) error {
	dir := e.BundleDir(project, a.AuditID)
	passes := []passSummary{}
	units := map[string]*coverageUnit{}
	var unitOrder []string
	counts := map[string]*coverageCount{}
	for _, pp := range a.Plan.Passes {
		pdir := e.passDir(project, a.AuditID, pp.PassID)
		ps, err := e.loadPassState(pdir)
		if err != nil {
			ps = &PassState{PassID: pp.PassID, Status: PassPending}
		}
		eff := e.effectiveStatus(ps)
		passes = append(passes, passSummary{PassID: pp.PassID, Kind: pp.Kind, Units: pp.Units, Focus: pp.FocusClasses, Seed: pp.Seed, Status: eff,
			Attempt: ps.Attempt, Candidates: ps.Candidates, StartedAt: ps.StartedAt, FinishedAt: ps.FinishedAt, Summary: ps.Summary})
		if pp.Kind == "module" {
			for _, u := range pp.Units {
				cu := units[u]
				if cu == nil {
					cu = &coverageUnit{Unit: u}
					units[u] = cu
					unitOrder = append(unitOrder, u)
				}
				cu.Passes = append(cu.Passes, coveragePass{PassID: pp.PassID, Status: eff})
			}
		}
		var cf CoverageFile
		_ = readJSON(filepath.Join(pdir, "coverage.json"), &cf)
		for _, en := range cf.Entries {
			c := counts[en.Path]
			if c == nil {
				c = &coverageCount{Path: en.Path}
				counts[en.Path] = c
			}
			switch en.Status {
			case "reviewed":
				c.Reviewed++
			case "partial":
				c.Partial++
			case "skipped":
				c.Skipped++
			}
		}
	}
	sort.Strings(unitOrder)
	uncovered := []string{}
	unitList := []coverageUnit{}
	for _, u := range unitOrder {
		cu := units[u]
		ok := false
		for _, p := range cu.Passes {
			ok = ok || p.Status == PassDone || p.Status == PassPartial
		}
		if !ok {
			uncovered = append(uncovered, u)
		}
		unitList = append(unitList, *cu)
	}
	entries := []coverageCount{}
	paths := make([]string, 0, len(counts))
	for p := range counts {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		entries = append(entries, *counts[p])
	}
	shards, _ := e.listShards(project, a.AuditID)

	list := func(class string) []listItem {
		out := []listItem{}
		for _, it := range res.Items {
			if it.Class != class || it.Merged == nil {
				continue
			}
			m := it.Merged
			out = append(out, listItem{StableKey: it.StableKey, MergeKey: it.MergeKey, Title: m.Title, File: m.File, Line: m.Line, VulnClass: m.VulnClass,
				Severity: m.Severity, Hits: m.Hits, Passes: m.Passes, Basis: it.Basis, Reason: it.Reason, Description: m.Description, Verdict: it.Verdict})
		}
		return out
	}
	files := map[string]any{
		BundleSummary: map[string]any{
			"audit_id": a.AuditID, "project": a.Project, "repo": a.Repo, "target": a.Target, "trigger": a.Trigger, "created_at": a.CreatedAt,
			"finalized_at": res.FinalizedAt, "config": a.Config, "estimate": a.Plan.Estimate, "counts": res.Counts, "passes": passes, "shards": shards,
			"baseline": map[string]any{"new": res.Counts.New, "still_present": res.Counts.StillPresent, "fixed": res.Fixed, "not_redetected": res.NotRedetected},
		},
		BundleNeedsValidation: map[string]any{"audit_id": a.AuditID, "items": list(ClassNeedsValidation)},
		BundleExcluded:        map[string]any{"audit_id": a.AuditID, "items": list(ClassExcluded)},
		BundleCoverage:        map[string]any{"audit_id": a.AuditID, "scope": a.Config.Scope, "units": unitList, "uncovered_units": uncovered, "entries": entries},
	}
	for name, v := range files {
		if err := writeJSON(filepath.Join(dir, name), v); err != nil {
			return err
		}
	}
	return writeFileAtomic(filepath.Join(dir, BundleReport), []byte(e.renderReport(a, res, passes, uncovered)))
}

func (e *Engine) renderReport(a *Audit, res *Result, passes []passSummary, uncovered []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 代码审计报告\n\n- 目标：`%s`\n- 审计：%s（%s）\n- 提交：%s\n- 范围：%s\n", a.Target, a.AuditID, triggerText(a.Trigger), orDash(a.Config.SourceRef.Commit), a.Config.Scope.Mode)
	done, failed := 0, 0
	for _, p := range passes {
		switch p.Status {
		case PassDone, PassPartial:
			done++
		case PassFailed, PassLost:
			failed++
		}
	}
	fmt.Fprintf(&b, "- 路数：计划 %d，完成 %d，失败或丢失 %d\n\n", len(passes), done, failed)
	c := res.Counts
	fmt.Fprintf(&b, "## 结果\n\n已确认 %d（新增 %d，仍存在 %d），待确认 %d，已排除 %d，已修复 %d。\n\n", c.Confirmed, c.New, c.StillPresent, c.NeedsValidation, c.Excluded, c.Fixed)
	section := func(title, class string) {
		var rows []*ResultItem
		for i := range res.Items {
			if res.Items[i].Class == class && res.Items[i].Merged != nil {
				rows = append(rows, &res.Items[i])
			}
		}
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s\n\n", title)
		for _, it := range rows {
			m := it.Merged
			tag := ""
			if it.BaselineStatus != "" {
				tag = "　" + baselineText(it.BaselineStatus)
			}
			fmt.Fprintf(&b, "### %s\n\n- `%s:%d`　%s　%s　%d/%d 路命中　%s%s\n\n%s\n\n", m.Title, m.File, m.Line, m.VulnClass, m.Severity, m.Hits, m.Passes, basisText(it.Basis), tag, m.Description)
			if it.Reason != "" {
				b.WriteString("原因：" + it.Reason + "\n\n")
			}
		}
	}
	section("已确认", ClassConfirmed)
	section("待确认", ClassNeedsValidation)
	section("已排除", ClassExcluded)
	if len(res.Fixed) > 0 {
		b.WriteString("## 已修复\n\n")
		for _, f := range res.Fixed {
			fmt.Fprintf(&b, "- %s（`%s`）\n", f.Title, f.File)
		}
		b.WriteString("\n")
	}
	if len(res.NotRedetected) > 0 {
		b.WriteString("## 本次没有再报出，但代码还在\n\n")
		for _, f := range res.NotRedetected {
			fmt.Fprintf(&b, "- %s（`%s`）\n", f.Title, f.File)
		}
		b.WriteString("\n")
	}
	if len(uncovered) > 0 {
		b.WriteString("## 没有被完成的路覆盖的目录\n\n")
		for _, u := range uncovered {
			b.WriteString("- `" + u + "`\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func triggerText(t string) string {
	switch t {
	case TriggerSchedule:
		return "定时"
	case TriggerMonitor:
		return "监控"
	}
	return "手动"
}

func baselineText(s string) string {
	switch s {
	case BaselineNew:
		return "新增"
	case BaselineReopened:
		return "重新出现"
	case BaselineStillPresent:
		return "仍存在"
	case BaselineFixed:
		return "已修复"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
