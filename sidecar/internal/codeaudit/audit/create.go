package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

// CreateInput is what the host knows when the user starts an audit.
type CreateInput struct {
	Project     string
	Target      string
	Repo        string // default: the target's slug
	Trigger     string // manual | schedule | monitor
	Passes      int    // 0 = DefaultPasses (4 for schedule and monitor, set by the host)
	Concurrent  int    // 0 = DefaultConcurrent
	Profile     string
	VerifyLimit int
	Focus       []string
	Scope       Scope
	SourceRef   SourceRef
	HostBatchID string
}

// Create plans an audit, renders the prompt of every pass and writes audit.json. The host starts one task per
// plan.Passes entry with the prompt exactly as returned.
func (e *Engine) Create(in CreateInput) (*Audit, error) {
	if strings.TrimSpace(in.Project) == "" {
		return nil, errf("project is required")
	}
	target := filepath.Clean(in.Target)
	if !filepath.IsAbs(target) {
		return nil, errf("target must be an absolute directory path")
	}
	if in.Repo != "" && !store.ValidRepo(in.Repo) {
		return nil, errf("repo %q is not a valid repository name", in.Repo)
	}
	if inside(e.Store.Root(), target) {
		return nil, errf("the audit data directory itself cannot be audited")
	}
	switch in.Trigger {
	case "":
		in.Trigger = TriggerManual
	case TriggerManual, TriggerSchedule, TriggerMonitor:
	default:
		return nil, errf("unknown trigger %q", in.Trigger)
	}
	switch in.Profile {
	case "":
		in.Profile = "standard"
	case "quick", "standard", "deep":
	default:
		return nil, errf("unknown profile %q", in.Profile)
	}
	if in.Scope.Mode == "" {
		in.Scope.Mode = "repo"
	}
	if in.Scope.Mode == "diff" && len(in.Scope.ChangedFiles) == 0 {
		return nil, errf("diff scope needs changed_files")
	}
	if in.Scope.Paths == nil {
		in.Scope.Paths = []string{}
	}
	if in.Scope.ChangedFiles == nil {
		in.Scope.ChangedFiles = []string{}
	}
	if in.Passes == 0 {
		in.Passes = DefaultPasses
	}
	if in.Concurrent == 0 {
		in.Concurrent = DefaultConcurrent
	}
	if in.Concurrent < 1 || in.Concurrent > MaxPasses {
		return nil, errf("concurrent must be between 1 and %d", MaxPasses)
	}
	if in.VerifyLimit == 0 {
		in.VerifyLimit = DefaultVerifyLimit
	}
	if in.VerifyLimit < 0 || in.VerifyLimit > 500 {
		return nil, errf("verify_limit must be between 0 and 500")
	}
	if in.Focus == nil {
		in.Focus = []string{}
	}
	plan, err := BuildPlan(PlanInput{Target: target, Passes: in.Passes, Scope: in.Scope, Profile: in.Profile})
	if err != nil {
		return nil, &Error{Msg: err.Error()}
	}
	repo := in.Repo
	if repo == "" {
		repo = store.RepoSlug(target)
	}
	a := &Audit{
		Project: in.Project, Repo: repo, Target: target, Trigger: in.Trigger, CreatedAt: e.ts(), UpdatedAt: e.ts(),
		Config: Config{Passes: in.Passes, Concurrent: in.Concurrent, Profile: in.Profile, VerifyLimit: in.VerifyLimit, Focus: in.Focus,
			Scope: in.Scope, SourceRef: in.SourceRef, HostBatchID: in.HostBatchID},
		Plan: plan, Stage: StagePlanned, StageAt: map[string]string{StagePlanned: e.ts()},
	}
	if err := os.MkdirAll(e.projectAuditsDir(in.Project), 0o700); err != nil {
		return nil, err
	}
	for tries := 0; ; tries++ {
		a.AuditID = newAuditID(e.Now())
		if err := os.Mkdir(e.AuditDir(in.Project, a.AuditID), 0o700); err == nil {
			break
		} else if !errors.Is(err, os.ErrExist) || tries > 20 {
			return nil, err
		}
	}
	for i := range a.Plan.Passes {
		a.Plan.Passes[i].Prompt = renderPassPrompt(a, &a.Plan.Passes[i])
	}
	if err := writeJSON(e.auditPath(in.Project, a.AuditID), a); err != nil {
		return nil, err
	}
	return a, nil
}

// inside reports whether path is dir or below it (both resolved when they exist).
func inside(dir, path string) bool {
	resolve := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return filepath.Clean(p)
	}
	d, p := resolve(dir), resolve(path)
	rel, err := filepath.Rel(d, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Stop ends an audit the user stopped or the host cancelled: candidates are kept, the baseline is not touched and
// nothing is published. Calling it again is harmless. A finalized audit (publishing or complete) cannot be stopped.
func (e *Engine) Stop(project, auditID, reason string) error {
	return e.endAudit(project, auditID, reason, StageStopped, StageFailed)
}

// Fail ends an audit that cannot continue (for example every verification task failed). Same effects as Stop.
func (e *Engine) Fail(project, auditID, reason string) error {
	return e.endAudit(project, auditID, reason, StageFailed, StageStopped)
}

func (e *Engine) endAudit(project, auditID, reason, to, other string) error {
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	_, err := e.mutateAudit(project, auditID, func(a *Audit) error {
		switch a.Stage {
		case to:
			return nil
		case other:
			return errf("audit %s is already %s", auditID, a.Stage)
		case StageFinalizing, StagePublishing, StageComplete:
			return errf("audit %s is already finalizing or finalized (%s) and cannot be %s", auditID, a.Stage, to)
		}
		a.StopReason = reason
		e.setStage(a, to)
		a.Counts.PassesDone, a.Counts.PassesFailed = e.countPasses(project, auditID, a)
		return nil
	})
	return err
}
