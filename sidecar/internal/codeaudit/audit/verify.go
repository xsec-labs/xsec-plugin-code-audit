package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

var (
	verdictValues      = map[string]bool{"confirmed": true, "rejected": true, "inconclusive": true}
	reachabilityValues = map[string]bool{"reachable": true, "conditional": true, "unreachable": true, "unknown": true}
)

func (e *Engine) shardDir(project, auditID, shardID string) string {
	return filepath.Join(e.AuditDir(project, auditID), "verify", shardID)
}

// VerifyItem is what the verifier sees: the finding without the vote count.
type VerifyItem struct {
	MergeKey    string    `json:"merge_key"`
	File        string    `json:"file"`
	Line        int       `json:"line"`
	Symbol      string    `json:"symbol,omitempty"`
	VulnClass   string    `json:"vuln_class"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Trace       []Step    `json:"trace"`
	Evidence    []Step    `json:"evidence"`
	Sink        Step      `json:"sink"`
	RootCause   string    `json:"root_cause,omitempty"`
	Conditions  string    `json:"conditions,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
	Variants    []Variant `json:"variants"`
}

// VerifyNextResult is the answer of verify_next.
type VerifyNextResult struct {
	Done      bool        `json:"done"`
	Item      *VerifyItem `json:"item,omitempty"`
	Remaining int         `json:"remaining"`
}

// withShard runs fn while holding the lock of one verification shard: ownership checks and state changes of a
// shard are read-modify-write, and the MCP server runs tool calls concurrently. Lock order: audit.json, then a
// pass or a shard; never two of those together.
func (e *Engine) withShard(project, auditID, shardID string, fn func() error) error {
	if err := checkID(auditRe, "audit_id", auditID); err != nil {
		return err
	}
	if err := checkID(shardRe, "shard_id", shardID); err != nil {
		return err
	}
	dir := e.shardDir(project, auditID, shardID)
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errf("audit %s has no verification shard %s", auditID, shardID)
		}
		return err
	}
	return store.WithFileLock(filepath.Join(dir, "shard.json"), fn)
}

func (e *Engine) loadShard(project, auditID, shardID string) (*Audit, *Shard, string, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, nil, "", err
	}
	if err := checkID(shardRe, "shard_id", shardID); err != nil {
		return nil, nil, "", err
	}
	if a.Stage != StageVerifying {
		return nil, nil, "", errf("audit %s is in stage %s; verification only runs while verifying", auditID, a.Stage)
	}
	dir := e.shardDir(project, auditID, shardID)
	var sh Shard
	if err := readJSON(filepath.Join(dir, "shard.json"), &sh); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", errf("audit %s has no verification shard %s", auditID, shardID)
		}
		return nil, nil, "", err
	}
	return a, &sh, dir, nil
}

func (e *Engine) hasVerdict(dir, key string) bool {
	_, err := os.Stat(filepath.Join(dir, "verdicts", key+".json"))
	return err == nil
}

func (e *Engine) touchShard(dir string, sh *Shard, owner string) error {
	if sh.Owner != "" && owner != "" && sh.Owner != owner {
		return errf("shard %s belongs to another task", sh.ShardID)
	}
	if sh.Status == "done" {
		return errf("shard %s is already finished", sh.ShardID)
	}
	if owner != "" {
		sh.Owner = owner
	}
	sh.Status, sh.LastSeen = "running", e.ts()
	if sh.StartedAt == "" {
		sh.StartedAt = e.ts()
	}
	return writeJSON(filepath.Join(dir, "shard.json"), sh)
}

// VerifyNext returns the next finding of the shard that has no verdict yet.
func (e *Engine) VerifyNext(project, auditID, shardID, owner string) (res *VerifyNextResult, err error) {
	err = e.withShard(project, auditID, shardID, func() error {
		res, err = e.verifyNext(project, auditID, shardID, owner)
		return err
	})
	return res, err
}

func (e *Engine) verifyNext(project, auditID, shardID, owner string) (*VerifyNextResult, error) {
	_, sh, dir, err := e.loadShard(project, auditID, shardID)
	if err != nil {
		return nil, err
	}
	mf, err := e.LoadMerged(project, auditID)
	if err != nil {
		return nil, err
	}
	byKey := map[string]*Merged{}
	for i := range mf.Items {
		byKey[mf.Items[i].MergeKey] = &mf.Items[i]
	}
	var next *Merged
	remaining := 0
	for _, k := range sh.MergeKeys {
		if e.hasVerdict(dir, k) {
			continue
		}
		remaining++
		if next == nil {
			next = byKey[k]
		}
	}
	if err := e.touchShard(dir, sh, owner); err != nil {
		return nil, err
	}
	if next == nil {
		return &VerifyNextResult{Done: true}, nil
	}
	return &VerifyNextResult{Item: &VerifyItem{
		MergeKey: next.MergeKey, File: next.File, Line: next.Line, Symbol: next.Symbol, VulnClass: next.VulnClass, Title: next.Title,
		Description: next.Description, Severity: next.Severity, Trace: next.Trace, Evidence: next.Evidence, Sink: next.Sink,
		RootCause: next.RootCause, Conditions: next.Conditions, Remediation: next.Remediation, Variants: next.Variants,
	}, Remaining: remaining}, nil
}

// VerifyPutInput is one verdict.
type VerifyPutInput struct {
	MergeKey        string
	Verdict         string
	Reason          string
	Reachability    string
	Evidence        []Step
	CounterEvidence []Step
	Severity        *SeverityOverride
	Refined         *Refined
}

// VerifyPut stores the verdict for one finding of the shard.
func (e *Engine) VerifyPut(project, auditID, shardID, owner string, in VerifyPutInput) error {
	return e.withShard(project, auditID, shardID, func() error {
		return e.verifyPut(project, auditID, shardID, owner, in)
	})
}

func (e *Engine) verifyPut(project, auditID, shardID, owner string, in VerifyPutInput) error {
	a, sh, dir, err := e.loadShard(project, auditID, shardID)
	if err != nil {
		return err
	}
	if err := checkID(keyRe, "merge_key", in.MergeKey); err != nil {
		return err
	}
	member := false
	for _, k := range sh.MergeKeys {
		member = member || k == in.MergeKey
	}
	if !member {
		return errf("finding %s is not in shard %s", in.MergeKey, shardID)
	}
	if !verdictValues[in.Verdict] {
		return errf("verdict must be confirmed, rejected or inconclusive")
	}
	var errs []string
	textLimit("reason", in.Reason, 4000, true, &errs)
	if len(strings.TrimSpace(in.Reason)) < 20 && len(errs) == 0 {
		errs = append(errs, "reason must be at least 20 bytes: say what you checked")
	}
	if in.Reachability == "" {
		in.Reachability = "unknown"
	}
	if !reachabilityValues[in.Reachability] {
		errs = append(errs, "reachability must be reachable, conditional, unreachable or unknown")
	}
	if in.Verdict == "confirmed" && len(in.Evidence) == 0 {
		errs = append(errs, "confirmed needs at least one evidence entry (file, line, description)")
	}
	if in.Verdict == "rejected" && len(in.CounterEvidence) == 0 {
		errs = append(errs, "rejected needs at least one counter_evidence entry that shows what stops the attack")
	}
	if len(in.Evidence) > MaxEvidenceSteps || len(in.CounterEvidence) > MaxEvidenceSteps {
		errs = append(errs, "too many evidence entries")
	}
	if in.Severity != nil {
		if !severityValues[in.Severity.Overall] {
			errs = append(errs, "severity.overall must be informational, low, medium, high or critical")
		}
		textLimit("severity.reason", in.Severity.Reason, 1000, true, &errs)
	}
	if in.Refined != nil {
		textLimit("refined.title", in.Refined.Title, 200, false, &errs)
		textLimit("refined.description", in.Refined.Description, 6000, false, &errs)
		textLimit("refined.remediation", in.Refined.Remediation, 3000, false, &errs)
		if len(in.Refined.Trace) > MaxTraceSteps {
			errs = append(errs, "refined.trace has too many steps")
		}
	}
	src, serr := source.New(a.Target)
	if serr != nil {
		return errf("the audited source %s is not readable: %v", a.Target, serr)
	}
	for i := range in.Evidence {
		freezeStep(src, &in.Evidence[i], "evidence["+strconv.Itoa(i)+"]", &errs)
	}
	for i := range in.CounterEvidence {
		freezeStep(src, &in.CounterEvidence[i], "counter_evidence["+strconv.Itoa(i)+"]", &errs)
	}
	if in.Refined != nil {
		for i := range in.Refined.Trace {
			if !traceKinds[in.Refined.Trace[i].Kind] {
				errs = append(errs, "refined.trace["+strconv.Itoa(i)+"].kind must be entrypoint, propagation or sink")
			}
			freezeStep(src, &in.Refined.Trace[i], "refined.trace["+strconv.Itoa(i)+"]", &errs)
		}
	}
	if len(errs) > 0 {
		return &Error{Msg: "verdict rejected: " + strings.Join(errs, "; ")}
	}
	if err := e.touchShard(dir, sh, owner); err != nil {
		return err
	}
	v := Verdict{MergeKey: in.MergeKey, ShardID: shardID, Verdict: in.Verdict, Reason: in.Reason, Reachability: in.Reachability,
		Evidence: nonNilSteps(in.Evidence), CounterEvidence: nonNilSteps(in.CounterEvidence), Severity: in.Severity, Refined: in.Refined, At: e.ts()}
	return writeJSON(filepath.Join(dir, "verdicts", in.MergeKey+".json"), &v)
}

func nonNilSteps(s []Step) []Step {
	if s == nil {
		return []Step{}
	}
	return s
}

// VerifyFinish ends a shard and says how many findings still have no verdict.
func (e *Engine) VerifyFinish(project, auditID, shardID, owner, summary string) (n int, err error) {
	err = e.withShard(project, auditID, shardID, func() error {
		n, err = e.verifyFinish(project, auditID, shardID, owner, summary)
		return err
	})
	return n, err
}

func (e *Engine) verifyFinish(project, auditID, shardID, owner, summary string) (int, error) {
	_, sh, dir, err := e.loadShard(project, auditID, shardID)
	if err != nil {
		return 0, err
	}
	if len(summary) > 4000 {
		return 0, errf("summary is longer than 4000 bytes")
	}
	if sh.Owner != "" && owner != "" && sh.Owner != owner {
		return 0, errf("shard %s belongs to another task", shardID)
	}
	left := 0
	for _, k := range sh.MergeKeys {
		if !e.hasVerdict(dir, k) {
			left++
		}
	}
	if sh.Status != "done" {
		sh.Status, sh.Summary, sh.LastSeen = "done", summary, e.ts()
		if err := writeJSON(filepath.Join(dir, "shard.json"), sh); err != nil {
			return 0, err
		}
	}
	return left, nil
}

// ShardAbort marks a shard failed (host: its task failed or was stopped).
func (e *Engine) ShardAbort(project, auditID, shardID, reason string) error {
	return e.withShard(project, auditID, shardID, func() error {
		return e.shardAbort(project, auditID, shardID, reason)
	})
}

func (e *Engine) shardAbort(project, auditID, shardID, reason string) error {
	_, sh, dir, err := e.loadShard(project, auditID, shardID)
	if err != nil {
		return err
	}
	if sh.Status == "done" {
		return nil
	}
	sh.Status, sh.Summary, sh.LastSeen = "failed", reason, e.ts()
	return writeJSON(filepath.Join(dir, "shard.json"), sh)
}

// PeekResult is a stretch of the audited source.
type PeekResult struct {
	File    string         `json:"file"`
	Snippet source.Snippet `json:"snippet"`
	SHA256  string         `json:"file_sha256"`
	Lines   int            `json:"total_lines"`
}

// Peek reads a window of the audited source, inside the repository only.
func (e *Engine) Peek(project, auditID, file string, line, radius int) (*PeekResult, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, err
	}
	if radius < 1 || radius > 40 {
		return nil, errf("radius must be between 1 and 40")
	}
	file = cleanRel(file)
	if file == "" || strings.HasPrefix(file, "/") || strings.Contains(file, "..") {
		return nil, errf("file must be a repository-relative path")
	}
	src, err := source.New(a.Target)
	if err != nil {
		return nil, errf("the audited source is not readable: %v", err)
	}
	f, why := src.Open(file)
	if f == nil {
		return nil, errf("%q %s", file, why)
	}
	sn, why := f.Window(line, radius)
	if why != "" {
		return nil, errf("%s", why)
	}
	return &PeekResult{File: file, Snippet: sn, SHA256: f.SHA256, Lines: len(f.Lines)}, nil
}
