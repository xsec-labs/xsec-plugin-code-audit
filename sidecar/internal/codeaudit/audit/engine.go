package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

// Engine is the audit store plus a clock. All exported operations are methods of it.
type Engine struct {
	Store *store.Store
	Now   func() time.Time
}

// NewEngine builds an engine over a store; now may be nil.
func NewEngine(s *store.Store, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	return &Engine{Store: s, Now: now}
}

var (
	auditRe = regexp.MustCompile(`^aud-[0-9]{8}-[0-9a-f]{4,8}$`)
	passRe  = regexp.MustCompile(`^p[0-9]{2}$`)
	shardRe = regexp.MustCompile(`^s[0-9]{2,3}$`)
	keyRe   = regexp.MustCompile(`^m-[0-9a-f]{16}$`)
	localRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// Error is a failure with a message meant for the model or the host.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errf(format string, a ...any) error { return &Error{Msg: fmt.Sprintf(format, a...)} }

func (e *Engine) ts() string { return e.Now().UTC().Format(time.RFC3339) }

func (e *Engine) projectAuditsDir(project string) string {
	return filepath.Join(e.Store.Root(), "audits", store.SafeProject(project))
}

// AuditDir is the directory of one audit.
func (e *Engine) AuditDir(project, id string) string {
	return filepath.Join(e.projectAuditsDir(project), id)
}

func (e *Engine) auditPath(project, id string) string {
	return filepath.Join(e.AuditDir(project, id), "audit.json")
}

func (e *Engine) baselinePath(project, repo string) string {
	return filepath.Join(e.Store.Root(), "projects", store.SafeProject(project), "baseline", repo+".json")
}

func checkID(re *regexp.Regexp, what, id string) error {
	if !re.MatchString(id) {
		return errf("invalid %s %q", what, id)
	}
	return nil
}

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", filepath.Base(path), err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFile(path, append(raw, '\n'))
}

// LoadAudit reads audit.json without locking: a reader always sees a whole version.
func (e *Engine) LoadAudit(project, id string) (*Audit, error) {
	if err := checkID(auditRe, "audit_id", id); err != nil {
		return nil, err
	}
	var a Audit
	if err := readJSON(e.auditPath(project, id), &a); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errf("audit %s does not exist in this project", id)
		}
		return nil, err
	}
	return &a, nil
}

// mutateAudit changes audit.json under its file lock.
func (e *Engine) mutateAudit(project, id string, fn func(*Audit) error) (*Audit, error) {
	if err := checkID(auditRe, "audit_id", id); err != nil {
		return nil, err
	}
	path := e.auditPath(project, id)
	var out *Audit
	err := store.WithFileLock(path, func() error {
		var a Audit
		if err := readJSON(path, &a); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errf("audit %s does not exist in this project", id)
			}
			return err
		}
		if err := fn(&a); err != nil {
			return err
		}
		a.UpdatedAt = e.ts()
		out = &a
		return writeJSON(path, &a)
	})
	return out, err
}

// setStage records a stage change (callers hold the audit lock through mutateAudit).
func (e *Engine) setStage(a *Audit, stage string) {
	if a.Stage == stage {
		return
	}
	a.Stage = stage
	if a.StageAt == nil {
		a.StageAt = map[string]string{}
	}
	a.StageAt[stage] = e.ts()
}

func newAuditID(now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("aud-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(b[:]))
}

// ListAudits lists a project's audits, newest first.
func (e *Engine) ListAudits(project, repo string, limit int) ([]*Audit, error) {
	ents, err := os.ReadDir(e.projectAuditsDir(project))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Audit
	for _, d := range ents {
		if !d.IsDir() || !auditRe.MatchString(d.Name()) {
			continue
		}
		a, err := e.LoadAudit(project, d.Name())
		if err != nil || (repo != "" && a.Repo != repo) {
			continue
		}
		out = append(out, a)
	}
	// ids start with the date, so a reverse sort by creation time then id is newest first
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt > out[i].CreatedAt || (out[j].CreatedAt == out[i].CreatedAt && out[j].AuditID > out[i].AuditID) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func writeFileAtomic(path string, data []byte) error { return store.WriteFile(path, data) }
