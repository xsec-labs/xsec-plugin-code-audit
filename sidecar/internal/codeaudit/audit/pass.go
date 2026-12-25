package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

var (
	severityValues   = map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}
	confidenceValues = map[string]bool{"low": true, "medium": true, "high": true}
	traceKinds       = map[string]bool{"entrypoint": true, "propagation": true, "sink": true}
	cweRe            = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
)

func (e *Engine) passDir(project, auditID, passID string) string {
	return filepath.Join(e.AuditDir(project, auditID), "passes", passID)
}

// withPass runs fn while holding the lock of one pass. A pass's files have one writer per tool call, but the MCP
// server runs tool calls of one agent concurrently, so every read-modify-write of them goes through this lock.
// Lock order is audit.json first, then a pass; nothing takes them the other way round.
func (e *Engine) withPass(project, auditID, passID string, fn func(dir string) error) error {
	// the ids become path segments: check them before a lock file is created anywhere
	if err := checkID(auditRe, "audit_id", auditID); err != nil {
		return err
	}
	if err := checkID(passRe, "pass_id", passID); err != nil {
		return err
	}
	dir := e.passDir(project, auditID, passID)
	return store.WithFileLock(filepath.Join(dir, "pass.json"), func() error { return fn(dir) })
}

func (e *Engine) loadPassState(dir string) (*PassState, error) {
	var ps PassState
	if err := readJSON(filepath.Join(dir, "pass.json"), &ps); err != nil {
		return nil, err
	}
	return &ps, nil
}

func (e *Engine) savePassState(dir string, ps *PassState) error {
	return writeJSON(filepath.Join(dir, "pass.json"), ps)
}

// effectiveStatus turns a running pass nobody has heard from into lost.
func (e *Engine) effectiveStatus(ps *PassState) string {
	if ps.Status == PassRunning && ps.LastSeen != "" {
		if t, err := time.Parse(time.RFC3339, ps.LastSeen); err == nil && e.Now().Sub(t) > PassLostAfterMinutes*time.Minute {
			return PassLost
		}
	}
	return ps.Status
}

// PassAssignment is what pass_start returns.
type PassAssignment struct {
	AuditID      string   `json:"audit_id"`
	PassID       string   `json:"pass_id"`
	Attempt      int      `json:"attempt"`
	Target       string   `json:"target"`
	Kind         string   `json:"kind"`
	Units        []string `json:"units"`
	FocusClasses []string `json:"focus_classes"`
	Seed         int      `json:"seed"`
	Scope        Scope    `json:"scope"`
	Focus        []string `json:"focus"`
	Classes      []string `json:"vuln_classes"`
	Limits       Limits   `json:"limits"`
	Candidates   int      `json:"candidates_so_far"`
}

// Limits tell the model how much it may write.
type Limits struct {
	MaxCandidates int `json:"max_candidates"`
	MaxPerCall    int `json:"max_per_call"`
	MaxTraceSteps int `json:"max_trace_steps"`
	MaxEvidence   int `json:"max_evidence_steps"`
	MaxCoverage   int `json:"max_coverage_entries"`
}

func limits() Limits {
	return Limits{MaxCandidates: MaxCandidatesPerPass, MaxPerCall: MaxCandidatesPerCall, MaxTraceSteps: MaxTraceSteps, MaxEvidence: MaxEvidenceSteps, MaxCoverage: MaxCoverageEntries}
}

func findPass(a *Audit, passID string) (*PassPlan, error) {
	if err := checkID(passRe, "pass_id", passID); err != nil {
		return nil, err
	}
	for i := range a.Plan.Passes {
		if a.Plan.Passes[i].PassID == passID {
			return &a.Plan.Passes[i], nil
		}
	}
	return nil, errf("audit %s has no pass %s", a.AuditID, passID)
}

// PassStart claims a pass for the calling task. Calling it again for the same pass is a retry.
func (e *Engine) PassStart(project, auditID, passID, owner string) (*PassAssignment, error) {
	var asg *PassAssignment
	_, err := e.mutateAudit(project, auditID, func(a *Audit) error {
		pp, err := findPass(a, passID)
		if err != nil {
			return err
		}
		switch a.Stage {
		case StagePlanned:
			e.setStage(a, StageHunting)
		case StageHunting:
		default:
			return errf("audit %s is in stage %s; passes can only start while hunting", auditID, a.Stage)
		}
		if err := os.MkdirAll(e.passDir(project, auditID, passID), 0o700); err != nil {
			return err
		}
		return e.withPass(project, auditID, passID, func(dir string) error {
			ps, err := e.loadPassState(dir)
			switch {
			case errors.Is(err, os.ErrNotExist):
				ps = &PassState{PassID: passID, Status: PassPending}
			case err != nil:
				return err
			}
			switch eff := e.effectiveStatus(ps); eff {
			case PassDone, PassPartial:
				return errf("pass %s already finished (%s)", passID, ps.Status)
			case PassRunning:
				if ps.Owner != "" && owner != "" && ps.Owner != owner {
					return errf("pass %s is running under another task", passID)
				}
			}
			ps.Status, ps.Attempt, ps.Owner = PassRunning, ps.Attempt+1, owner
			if ps.StartedAt == "" {
				ps.StartedAt = e.ts()
			}
			ps.LastSeen, ps.AbortReason = e.ts(), ""
			if err := e.savePassState(dir, ps); err != nil {
				return err
			}
			asg = &PassAssignment{AuditID: auditID, PassID: passID, Attempt: ps.Attempt, Target: a.Target, Kind: pp.Kind, Units: pp.Units,
				FocusClasses: pp.FocusClasses, Seed: pp.Seed, Scope: a.Config.Scope, Focus: a.Config.Focus, Classes: ClassIDs(),
				Limits: limits(), Candidates: ps.Candidates}
			return nil
		})
	})
	return asg, err
}

// runningPass loads a pass that accepts writes: started, not finished, owned by the caller.
func (e *Engine) runningPass(project, auditID, passID, owner string) (*Audit, string, *PassState, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, "", nil, err
	}
	if _, err := findPass(a, passID); err != nil {
		return nil, "", nil, err
	}
	if a.Stage != StageHunting {
		return nil, "", nil, errf("audit %s is in stage %s; passes only write while hunting", auditID, a.Stage)
	}
	dir := e.passDir(project, auditID, passID)
	ps, err := e.loadPassState(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil, errf("call code_audit_pass_start for %s first", passID)
	}
	if err != nil {
		return nil, "", nil, err
	}
	if ps.Status != PassRunning {
		return nil, "", nil, errf("pass %s is %s, not running", passID, ps.Status)
	}
	if ps.Owner != "" && owner != "" && ps.Owner != owner {
		return nil, "", nil, errf("pass %s belongs to another task", passID)
	}
	return a, dir, ps, nil
}

// CandidateResult is the per-candidate outcome of PutCandidates.
type CandidateResult struct {
	Accepted []string `json:"accepted"`
	Rejected []Reject `json:"rejected"`
	Total    int      `json:"total"`
}

// Reject says why one candidate was not stored.
type Reject struct {
	LocalID string   `json:"local_id"`
	Errors  []string `json:"errors"`
}

// PutCandidates validates and stores candidates of a running pass. Valid ones are stored, invalid ones come back
// with reasons; the same local_id replaces the earlier version.
func (e *Engine) PutCandidates(project, auditID, passID, owner string, in []Candidate) (*CandidateResult, error) {
	if len(in) == 0 || len(in) > MaxCandidatesPerCall {
		return nil, errf("candidates: send between 1 and %d per call", MaxCandidatesPerCall)
	}
	var res *CandidateResult
	err := e.withPass(project, auditID, passID, func(string) error {
		var err error
		res, err = e.putCandidatesLocked(project, auditID, passID, owner, in)
		return err
	})
	return res, err
}

func (e *Engine) putCandidatesLocked(project, auditID, passID, owner string, in []Candidate) (*CandidateResult, error) {
	a, dir, ps, err := e.runningPass(project, auditID, passID, owner)
	if err != nil {
		return nil, err
	}
	var cf CandidateFile
	if err := readJSON(filepath.Join(dir, "candidates.json"), &cf); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	idx := map[string]int{}
	for i, c := range cf.Candidates {
		idx[c.LocalID] = i
	}
	src, err := source.New(a.Target)
	if err != nil {
		return nil, errf("the audited source %s is not readable: %v", a.Target, err)
	}
	res := &CandidateResult{Accepted: []string{}, Rejected: []Reject{}}
	seen := map[string]bool{}
	for _, c := range in {
		errs := e.prepareCandidate(src, &c)
		if seen[c.LocalID] {
			errs = append(errs, "local_id is repeated in this call")
		}
		seen[c.LocalID] = true
		if _, replace := idx[c.LocalID]; !replace && len(cf.Candidates) >= MaxCandidatesPerPass && len(errs) == 0 {
			errs = append(errs, fmt.Sprintf("this pass already has %d candidates (the limit)", MaxCandidatesPerPass))
		}
		if len(errs) > 0 {
			res.Rejected = append(res.Rejected, Reject{LocalID: c.LocalID, Errors: errs})
			continue
		}
		if i, ok := idx[c.LocalID]; ok {
			cf.Candidates[i] = c
		} else {
			idx[c.LocalID] = len(cf.Candidates)
			cf.Candidates = append(cf.Candidates, c)
		}
		res.Accepted = append(res.Accepted, c.LocalID)
	}
	if len(res.Accepted) > 0 {
		raw := estimateSize(cf)
		if raw > MaxCandidateBytes {
			return nil, errf("this pass's candidates would exceed %d MiB; shorten descriptions or finish the pass", MaxCandidateBytes>>20)
		}
		if err := writeJSON(filepath.Join(dir, "candidates.json"), &cf); err != nil {
			return nil, err
		}
	}
	ps.Candidates, ps.LastSeen = len(cf.Candidates), e.ts()
	if err := e.savePassState(dir, ps); err != nil {
		return nil, err
	}
	res.Total = len(cf.Candidates)
	return res, nil
}

func estimateSize(cf CandidateFile) int {
	n := 0
	for _, c := range cf.Candidates {
		n += len(c.Title) + len(c.Description) + len(c.RootCause) + len(c.Remediation) + len(c.Conditions) + 600
		for _, s := range append(append([]Step{}, c.Trace...), c.Evidence...) {
			n += len(s.Description) + 300
			for _, l := range s.Snippet.Lines {
				n += len(l)
			}
		}
	}
	return n
}

// NormalizeLine collapses whitespace so the anchor survives re-indentation.
func NormalizeLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// AnchorOf is the short hash of a normalized source line.
func AnchorOf(line string) string {
	sum := sha256.Sum256([]byte(NormalizeLine(line)))
	return hex.EncodeToString(sum[:8])
}

func cleanRel(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return p
}

func textLimit(name, s string, max int, required bool, errs *[]string) {
	switch {
	case required && strings.TrimSpace(s) == "":
		*errs = append(*errs, name+" is required")
	case len(s) > max:
		*errs = append(*errs, fmt.Sprintf("%s is longer than %d bytes", name, max))
	case !utf8.ValidString(s):
		*errs = append(*errs, name+" is not valid UTF-8")
	}
}

// freezeStep checks a located line against the source and fills its snippet.
func freezeStep(src *source.Reader, s *Step, loc string, errs *[]string) {
	s.File = cleanRel(s.File)
	if s.File == "" || strings.HasPrefix(s.File, "/") || strings.Contains(s.File, "..") {
		*errs = append(*errs, loc+".file must be a repository-relative path")
		return
	}
	f, why := src.Open(s.File)
	if f == nil {
		*errs = append(*errs, fmt.Sprintf("%s.file: %q %s", loc, s.File, why))
		return
	}
	sn, why := f.Snippet(s.Line)
	if why != "" {
		*errs = append(*errs, fmt.Sprintf("%s.line: %s in %q", loc, why, s.File))
		return
	}
	s.SHA256, s.Snippet = f.SHA256, sn
	textLimit(loc+".description", s.Description, 1000, false, errs)
}

func (e *Engine) prepareCandidate(src *source.Reader, c *Candidate) []string {
	var errs []string
	if !localRe.MatchString(c.LocalID) {
		errs = append(errs, "local_id must match ^[a-z0-9][a-z0-9-]{0,39}$")
	}
	if !ValidClass(c.VulnClass) {
		errs = append(errs, "vuln_class must be one of "+strings.Join(ClassIDs(), ", "))
	}
	textLimit("title", c.Title, 200, true, &errs)
	textLimit("description", c.Description, 6000, true, &errs)
	textLimit("root_cause", c.RootCause, 3000, false, &errs)
	textLimit("conditions", c.Conditions, 3000, false, &errs)
	textLimit("remediation", c.Remediation, 3000, false, &errs)
	textLimit("symbol", c.Symbol, 200, false, &errs)
	if !severityValues[c.Severity] {
		errs = append(errs, "severity must be informational, low, medium, high or critical")
	}
	if !confidenceValues[c.Confidence] {
		errs = append(errs, "confidence must be low, medium or high")
	}
	if len(c.Trace) > MaxTraceSteps {
		errs = append(errs, fmt.Sprintf("trace has more than %d steps", MaxTraceSteps))
	}
	if len(c.Evidence) > MaxEvidenceSteps {
		errs = append(errs, fmt.Sprintf("evidence has more than %d entries", MaxEvidenceSteps))
	}
	if len(c.CWE) > 5 {
		errs = append(errs, "cwe has more than 5 entries")
	}
	for _, w := range c.CWE {
		if !cweRe.MatchString(w) {
			errs = append(errs, fmt.Sprintf("cwe %q must look like CWE-79", w))
		}
	}
	if len(errs) > 0 && (c.File == "" || c.Line < 1) {
		// do not pile location errors on top of unusable input
		return errs
	}
	c.File = cleanRel(c.File)
	sink := Step{Kind: "sink", File: c.File, Line: c.Line}
	freezeStep(src, &sink, "file/line", &errs)
	if c.LineEnd != 0 && c.LineEnd < c.Line {
		errs = append(errs, "line_end must not be before line")
	}
	for i := range c.Trace {
		if !traceKinds[c.Trace[i].Kind] {
			errs = append(errs, fmt.Sprintf("trace[%d].kind must be entrypoint, propagation or sink", i))
		}
		freezeStep(src, &c.Trace[i], fmt.Sprintf("trace[%d]", i), &errs)
	}
	for i := range c.Evidence {
		c.Evidence[i].Kind = ""
		freezeStep(src, &c.Evidence[i], fmt.Sprintf("evidence[%d]", i), &errs)
	}
	if len(errs) > 0 {
		return errs
	}
	if len(sink.Snippet.Lines) == 0 {
		return []string{"cannot read the line"}
	}
	f, _ := src.Open(c.File)
	text := f.Lines[c.Line-1]
	if NormalizeLine(text) == "" {
		return []string{"the line is blank: point at the line that triggers the vulnerability"}
	}
	c.Anchor, c.Sink, c.StoredAt = AnchorOf(text), sink, e.ts()
	if c.Trace == nil {
		c.Trace = []Step{}
	}
	if c.Evidence == nil {
		c.Evidence = []Step{}
	}
	return nil
}

// PutCoverage replaces coverage entries by path.
func (e *Engine) PutCoverage(project, auditID, passID, owner string, entries []CoverageEntry) (int, error) {
	if len(entries) == 0 || len(entries) > MaxCoverageEntries {
		return 0, errf("entries: send between 1 and %d", MaxCoverageEntries)
	}
	var n int
	err := e.withPass(project, auditID, passID, func(string) error {
		var err error
		n, err = e.putCoverageLocked(project, auditID, passID, owner, entries)
		return err
	})
	return n, err
}

func (e *Engine) putCoverageLocked(project, auditID, passID, owner string, entries []CoverageEntry) (int, error) {
	_, dir, ps, err := e.runningPass(project, auditID, passID, owner)
	if err != nil {
		return 0, err
	}
	var cf CoverageFile
	if err := readJSON(filepath.Join(dir, "coverage.json"), &cf); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	byPath := map[string]int{}
	for i, c := range cf.Entries {
		byPath[c.Path] = i
	}
	for _, en := range entries {
		en.Path = strings.Trim(cleanRel(en.Path), "/")
		if en.Path == "" {
			en.Path = "."
		}
		if en.Path == "*" { // cleanRel strips the "./" of the root unit "./*"; "*" is no real path
			en.Path = RootUnit
		}
		if strings.Contains(en.Path, "..") || strings.HasPrefix(en.Path, "/") {
			return 0, errf("coverage path %q must be repository-relative", en.Path)
		}
		switch en.Status {
		case "reviewed", "partial", "skipped":
		default:
			return 0, errf("coverage status must be reviewed, partial or skipped")
		}
		if len(en.Note) > 500 {
			return 0, errf("coverage note is longer than 500 bytes")
		}
		if i, ok := byPath[en.Path]; ok {
			cf.Entries[i] = en
		} else if len(cf.Entries) < MaxCoverageEntries {
			byPath[en.Path] = len(cf.Entries)
			cf.Entries = append(cf.Entries, en)
		} else {
			return 0, errf("a pass keeps at most %d coverage entries", MaxCoverageEntries)
		}
	}
	sort.Slice(cf.Entries, func(i, j int) bool { return cf.Entries[i].Path < cf.Entries[j].Path })
	if err := writeJSON(filepath.Join(dir, "coverage.json"), &cf); err != nil {
		return 0, err
	}
	ps.LastSeen = e.ts()
	return len(cf.Entries), e.savePassState(dir, ps)
}

// PassFinish ends a pass. It is idempotent: a second call with the same status changes nothing.
func (e *Engine) PassFinish(project, auditID, passID, owner, status, summary string) (*PassState, error) {
	switch status {
	case PassDone, PassPartial, PassFailed:
	default:
		return nil, errf("status must be done, partial or failed")
	}
	if len(summary) > 4000 {
		return nil, errf("summary is longer than 4000 bytes")
	}
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, err
	}
	if _, err := findPass(a, passID); err != nil {
		return nil, err
	}
	var out *PassState
	err = e.withPass(project, auditID, passID, func(dir string) error {
		ps, err := e.loadPassState(dir)
		if errors.Is(err, os.ErrNotExist) {
			return errf("call code_audit_pass_start for %s first", passID)
		}
		if err != nil {
			return err
		}
		if ps.Owner != "" && owner != "" && ps.Owner != owner {
			return errf("pass %s belongs to another task", passID)
		}
		out = ps
		if ps.Status == status {
			return nil
		}
		if ps.Status == PassDone || ps.Status == PassPartial || ps.Status == PassFailed {
			return errf("pass %s already finished as %s", passID, ps.Status)
		}
		ps.Status, ps.Summary, ps.FinishedAt, ps.LastSeen = status, summary, e.ts(), e.ts()
		return e.savePassState(dir, ps)
	})
	return out, err
}

// PassAbort is called by the host when a pass's task failed or was stopped without finishing.
func (e *Engine) PassAbort(project, auditID, passID, reason string) error {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return err
	}
	if _, err := findPass(a, passID); err != nil {
		return err
	}
	if err := os.MkdirAll(e.passDir(project, auditID, passID), 0o700); err != nil {
		return err
	}
	return e.withPass(project, auditID, passID, func(dir string) error {
		ps, err := e.loadPassState(dir)
		if errors.Is(err, os.ErrNotExist) {
			ps = &PassState{PassID: passID}
		} else if err != nil {
			return err
		}
		if ps.Status == PassDone || ps.Status == PassPartial {
			return nil
		}
		ps.Status, ps.AbortReason, ps.FinishedAt, ps.LastSeen = PassFailed, reason, e.ts(), e.ts()
		return e.savePassState(dir, ps)
	})
}

// PassView is the status of one pass, with its effective status (lost passes included).
type PassView struct {
	PassState
	Effective string   `json:"effective_status"`
	Kind      string   `json:"kind"`
	Units     []string `json:"units"`
}

// PassStatus reports one pass.
func (e *Engine) PassStatus(project, auditID, passID string) (*PassView, error) {
	a, err := e.LoadAudit(project, auditID)
	if err != nil {
		return nil, err
	}
	pp, err := findPass(a, passID)
	if err != nil {
		return nil, err
	}
	ps, err := e.loadPassState(e.passDir(project, auditID, passID))
	if errors.Is(err, os.ErrNotExist) {
		ps = &PassState{PassID: passID, Status: PassPending}
	} else if err != nil {
		return nil, err
	}
	return &PassView{PassState: *ps, Effective: e.effectiveStatus(ps), Kind: pp.Kind, Units: pp.Units}, nil
}
