package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

// Publish operations.
const (
	OpUpsert    = "upsert"     // new, reopened or changed finding
	OpTouch     = "touch"      // still present and unchanged: update hits and last-seen audit
	OpMarkFixed = "mark_fixed" // the baseline found it fixed
)

// PublishPayload is shaped like the arguments of xsec_finding_upsert / the business finding row.
type PublishPayload struct {
	Fingerprint       string           `json:"fingerprint"`
	Title             string           `json:"title,omitempty"`
	Severity          string           `json:"severity,omitempty"`
	Confidence        string           `json:"confidence,omitempty"`
	Description       string           `json:"description,omitempty"`
	File              string           `json:"file,omitempty"`
	LineStart         int              `json:"line_start,omitempty"`
	LineEnd           int              `json:"line_end,omitempty"`
	CommitSHA         string           `json:"commit_sha,omitempty"`
	RepoFingerprint   string           `json:"repo_fingerprint,omitempty"`
	ReproductionSteps string           `json:"reproduction_steps,omitempty"`
	Impact            string           `json:"impact,omitempty"`
	Remediation       string           `json:"remediation,omitempty"`
	References        []map[string]any `json:"references"`
	Status            string           `json:"status"` // open | fixed
}

// PublishItem is one line of the publish queue.
type PublishItem struct {
	StableKey string         `json:"stable_key"`
	Op        string         `json:"op"`
	State     string         `json:"state"` // pending | acked
	FindingID string         `json:"finding_id,omitempty"`
	Status    string         `json:"status,omitempty"`
	Payload   PublishPayload `json:"payload"`
}

// PublishQueue is publish-queue.json.
type PublishQueue struct {
	AuditID string        `json:"audit_id"`
	Items   []PublishItem `json:"items"`
}

func (e *Engine) queuePath(project, auditID string) string {
	return filepath.Join(e.AuditDir(project, auditID), "publish-queue.json")
}

func repoFingerprint(repo string) string {
	if i := strings.LastIndex(repo, "-"); i >= 0 && len(repo)-i-1 == 8 {
		return repo[i+1:]
	}
	return repo
}

func confidenceOf(it *ResultItem) string {
	m := it.Merged
	switch {
	case it.Basis == "verified" && (it.Hits >= 2 || m.Confidence == "high"):
		return "high"
	case it.Basis == "verified":
		return "medium"
	}
	if m.Confidence == "high" {
		return "medium"
	}
	return m.Confidence
}

func basisText(basis string) string {
	switch basis {
	case "verified":
		return "已独立验证"
	case "multi_hit_unverified":
		return "多路命中，未独立验证"
	case "single_hit":
		return "仅一路命中，未验证"
	case "verifier_disagrees":
		return "多路命中，验证者不同意"
	case "rejected":
		return "验证者排除"
	case "not_in_diff":
		return "与本次改动无关"
	}
	return basis
}

func stepLines(steps []Step) string {
	var b strings.Builder
	for i, s := range steps {
		kind := s.Kind
		if kind != "" {
			kind = "[" + kind + "] "
		}
		fmt.Fprintf(&b, "%d. %s`%s:%d`", i+1, kind, s.File, s.Line)
		if s.Description != "" {
			b.WriteString(" — " + s.Description)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderMarkdown is the human text of a finding. snapshot adds the frozen source around the sink.
func renderMarkdown(title string, m *Merged, basis string, v *Verdict, snapshot bool) string {
	var b strings.Builder
	if title != "" {
		b.WriteString("# " + title + "\n\n")
	}
	b.WriteString(m.Description + "\n\n")
	loc := fmt.Sprintf("`%s:%d`", m.File, m.Line)
	if m.Symbol != "" {
		loc += "（" + m.Symbol + "）"
	}
	fmt.Fprintf(&b, "- 触发点：%s\n- 类型：%s　严重度：%s\n- 命中：%d/%d 路　%s\n", loc, m.VulnClass, m.Severity, m.Hits, m.Passes, basisText(basis))
	if len(m.CWE) > 0 {
		b.WriteString("- CWE：" + strings.Join(m.CWE, "、") + "\n")
	}
	if m.RootCause != "" {
		b.WriteString("\n## 根因\n" + m.RootCause + "\n")
	}
	if m.Conditions != "" {
		b.WriteString("\n## 利用条件\n" + m.Conditions + "\n")
	}
	if len(m.Trace) > 0 {
		b.WriteString("\n## 调用链\n" + stepLines(m.Trace))
	}
	if len(m.Evidence) > 0 {
		b.WriteString("\n## 证据\n" + stepLines(m.Evidence))
	}
	if snapshot && len(m.Sink.Snippet.Lines) > 0 {
		b.WriteString("\n## 触发点源码\n```\n")
		for i, l := range m.Sink.Snippet.Lines {
			fmt.Fprintf(&b, "%5d  %s\n", m.Sink.Snippet.StartLine+i, l)
		}
		b.WriteString("```\n")
	}
	if v != nil {
		fmt.Fprintf(&b, "\n## 验证结论\n%s（可达性：%s）：%s\n", v.Verdict, v.Reachability, v.Reason)
	}
	if m.Remediation != "" {
		b.WriteString("\n## 修复建议\n" + m.Remediation + "\n")
	}
	return b.String()
}

func (e *Engine) payloadOf(a *Audit, it *ResultItem, op string) PublishPayload {
	m := it.Merged
	p := PublishPayload{
		Fingerprint: "ca:" + it.StableKey, Title: m.Title, Severity: m.Severity, Confidence: confidenceOf(it),
		Description: renderMarkdown("", m, it.Basis, it.Verification, false), File: m.File, LineStart: m.Line, LineEnd: m.LineEnd,
		CommitSHA: a.Config.SourceRef.Commit, RepoFingerprint: repoFingerprint(a.Repo), Remediation: m.Remediation, Status: "open",
		Impact: m.Conditions,
	}
	p.References = []map[string]any{{
		"type": "code_audit", "audit_id": a.AuditID, "stable_key": it.StableKey, "vuln_class": m.VulnClass, "hits": m.Hits, "passes": m.Passes,
		"baseline_status": it.BaselineStatus, "verified": it.Basis == "verified", "basis": it.Basis, "last_seen_audit": a.AuditID,
	}}
	return p
}

// ensurePublishQueue writes the queue once; later calls read it.
func (e *Engine) ensurePublishQueue(project string, a *Audit, res *Result) (*PublishQueue, error) {
	path := e.queuePath(project, a.AuditID)
	var q PublishQueue
	err := store.WithFileLock(path, func() error {
		if err := readJSON(path, &q); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		q = PublishQueue{AuditID: a.AuditID, Items: []PublishItem{}}
		for i := range res.Items {
			it := &res.Items[i]
			if it.Class != ClassConfirmed || it.Suppressed {
				continue
			}
			op := OpUpsert
			if it.BaselineStatus == BaselineStillPresent && !it.ContentChanged {
				op = OpTouch
			}
			q.Items = append(q.Items, PublishItem{StableKey: it.StableKey, Op: op, State: "pending", Payload: e.payloadOf(a, it, op)})
		}
		for _, f := range res.Fixed {
			if f.Suppressed {
				continue
			}
			q.Items = append(q.Items, PublishItem{StableKey: f.StableKey, Op: OpMarkFixed, State: "pending", Payload: PublishPayload{
				Fingerprint: "ca:" + f.StableKey, Status: "fixed",
				References: []map[string]any{{"type": "code_audit", "audit_id": a.AuditID, "stable_key": f.StableKey, "baseline_status": BaselineFixed, "reason": f.Reason}},
			}})
		}
		return writeJSON(path, &q)
	})
	return &q, err
}

// PublishQueue returns the queue of an audit (empty before Finalize).
func (e *Engine) PublishQueue(project, auditID string) (*PublishQueue, error) {
	if err := checkID(auditRe, "audit_id", auditID); err != nil {
		return nil, err
	}
	var q PublishQueue
	if err := readJSON(e.queuePath(project, auditID), &q); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &PublishQueue{AuditID: auditID, Items: []PublishItem{}}, nil
		}
		return nil, err
	}
	return &q, nil
}

func (e *Engine) publishPending(project, auditID string) (int, error) {
	q, err := e.PublishQueue(project, auditID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, it := range q.Items {
		if it.State == "pending" {
			n++
		}
	}
	return n, nil
}

// PublishNext returns the first item that has not been acknowledged.
func (e *Engine) PublishNext(project, auditID string) (*PublishItem, int, error) {
	q, err := e.PublishQueue(project, auditID)
	if err != nil {
		return nil, 0, err
	}
	var next *PublishItem
	left := 0
	for i := range q.Items {
		if q.Items[i].State == "pending" {
			left++
			if next == nil {
				next = &q.Items[i]
			}
		}
	}
	return next, left, nil
}

// PublishAck records that the host wrote an item: the finding id goes into the baseline and the queue.
func (e *Engine) PublishAck(project, auditID, stableKey, findingID, status string) (int, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return 0, err
	}
	if len(findingID) > 200 || len(status) > 50 {
		return 0, errf("finding_id or status is too long")
	}
	path := e.queuePath(project, auditID)
	// The linkage goes into the baseline before the acknowledgement becomes durable: a crash in between leaves
	// the item pending, and acknowledging it again is harmless; the other order would lose the linkage for good.
	var peek PublishQueue
	if err := readJSON(path, &peek); err != nil {
		return 0, errf("audit %s has no publish queue yet", auditID)
	}
	known := false
	for i := range peek.Items {
		if peek.Items[i].StableKey == stableKey {
			known = true
		}
	}
	if !known {
		return 0, errf("the queue of %s has no item %s", auditID, stableKey)
	}
	if findingID != "" {
		err = store.WithFileLock(e.baselinePath(project, a.Repo), func() error {
			b, err := e.loadBaseline(project, a.Repo)
			if err != nil {
				return err
			}
			if en := b.Entries[stableKey]; en != nil && en.FindingID != findingID {
				en.FindingID = findingID
				return writeJSON(e.baselinePath(project, a.Repo), b)
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	left := 0
	err = store.WithFileLock(path, func() error {
		var q PublishQueue
		if err := readJSON(path, &q); err != nil {
			return errf("audit %s has no publish queue yet", auditID)
		}
		for i := range q.Items {
			if q.Items[i].StableKey == stableKey {
				q.Items[i].State, q.Items[i].FindingID, q.Items[i].Status = "acked", findingID, status
			}
			if q.Items[i].State == "pending" {
				left++
			}
		}
		return writeJSON(path, &q)
	})
	if err != nil {
		return 0, err
	}
	if left == 0 {
		_, err = e.mutateAudit(project, auditID, func(x *Audit) error {
			if x.Stage == StagePublishing {
				e.setStage(x, StageComplete)
			}
			return nil
		})
	}
	return left, err
}
