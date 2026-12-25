package audit

import "github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"

// Scope is what an audit covers.
type Scope struct {
	Mode  string   `json:"mode"` // repo | paths | diff
	Paths []string `json:"paths"`
	Base  string   `json:"base,omitempty"`
	Head  string   `json:"head,omitempty"`
	// ChangedFiles is computed by the host for diff mode (repository-relative, slash separated).
	ChangedFiles []string `json:"changed_files"`
}

// SourceRef is the reviewed commit.
type SourceRef struct {
	Commit string `json:"commit,omitempty"`
	Dirty  bool   `json:"dirty"`
}

// Config is what the user chose.
type Config struct {
	Passes      int       `json:"passes"`
	Concurrent  int       `json:"concurrent"`
	Profile     string    `json:"profile"`
	VerifyLimit int       `json:"verify_limit"`
	Focus       []string  `json:"focus"`
	Scope       Scope     `json:"scope"`
	SourceRef   SourceRef `json:"source_ref"`
	HostBatchID string    `json:"host_batch_id,omitempty"`
}

// PassPlan is one planned pass.
type PassPlan struct {
	PassID       string   `json:"pass_id"`
	Kind         string   `json:"kind"` // module | class | global
	Units        []string `json:"units"`
	FocusClasses []string `json:"focus_classes"`
	Seed         int      `json:"seed"`
	Prompt       string   `json:"prompt"`
}

// Estimate is the usage preview.
type Estimate struct {
	Passes           int   `json:"passes"`
	Files            int   `json:"files"`
	SourceBytes      int64 `json:"source_bytes"`
	EstTokensPerPass int64 `json:"est_tokens_per_pass"`
	Truncated        bool  `json:"truncated,omitempty"`
}

// Plan is the division of labour.
type Plan struct {
	Passes   []PassPlan `json:"passes"`
	Estimate Estimate   `json:"estimate"`
}

// Counts summarises an audit for lists.
type Counts struct {
	PassesDone      int `json:"passes_done"`
	PassesFailed    int `json:"passes_failed"`
	Candidates      int `json:"candidates"`
	Merged          int `json:"merged"`
	Verified        int `json:"verified"`
	Confirmed       int `json:"confirmed"`
	NeedsValidation int `json:"needs_validation"`
	Excluded        int `json:"excluded"`
	New             int `json:"new"`
	StillPresent    int `json:"still_present"`
	Fixed           int `json:"fixed"`
}

// Audit is audit.json.
type Audit struct {
	AuditID   string            `json:"audit_id"`
	Project   string            `json:"project"`
	Repo      string            `json:"repo"`
	Target    string            `json:"target"`
	CreatedAt string            `json:"created_at"`
	UpdatedAt string            `json:"updated_at"`
	Trigger   string            `json:"trigger"`
	Config    Config            `json:"config"`
	Plan      Plan              `json:"plan"`
	Stage     string            `json:"stage"`
	StageAt   map[string]string `json:"stage_at"`
	Counts    Counts            `json:"counts"`
	// StopReason says why the audit was stopped or failed.
	StopReason string `json:"stop_reason,omitempty"`
}

// ---- passes ----

// PassState is passes/<id>/pass.json.
type PassState struct {
	PassID      string `json:"pass_id"`
	Status      string `json:"status"`
	Attempt     int    `json:"attempt"`
	Owner       string `json:"owner,omitempty"` // host assignment id, when the host reports one
	StartedAt   string `json:"started_at,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
	Summary     string `json:"summary,omitempty"`
	AbortReason string `json:"abort_reason,omitempty"`
	Candidates  int    `json:"candidates"`
}

// Step is a located line of source with its frozen snippet.
type Step struct {
	Kind        string         `json:"kind,omitempty"` // entrypoint | propagation | sink (trace only)
	File        string         `json:"file"`
	Line        int            `json:"line"`
	Description string         `json:"description,omitempty"`
	SHA256      string         `json:"file_sha256,omitempty"`
	Snippet     source.Snippet `json:"snippet"`
}

// Candidate is one suspected vulnerability reported by a pass.
type Candidate struct {
	LocalID     string   `json:"local_id"`
	VulnClass   string   `json:"vuln_class"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	LineEnd     int      `json:"line_end,omitempty"`
	Symbol      string   `json:"symbol,omitempty"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Trace       []Step   `json:"trace"`
	Evidence    []Step   `json:"evidence"`
	RootCause   string   `json:"root_cause,omitempty"`
	Conditions  string   `json:"conditions,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CWE         []string `json:"cwe,omitempty"`
	// Computed by the sidecar.
	Anchor   string `json:"anchor"`
	Sink     Step   `json:"sink"`
	StoredAt string `json:"stored_at"`
}

// CandidateFile is passes/<id>/candidates.json.
type CandidateFile struct {
	Candidates []Candidate `json:"candidates"`
}

// CoverageEntry says how much of a path a pass looked at.
type CoverageEntry struct {
	Path   string `json:"path"`
	Status string `json:"status"` // reviewed | partial | skipped
	Note   string `json:"note,omitempty"`
}

// CoverageFile is passes/<id>/coverage.json.
type CoverageFile struct {
	Entries []CoverageEntry `json:"entries"`
}

// ---- merge ----

// Variant is how another pass described a merged finding.
type Variant struct {
	PassID      string `json:"pass_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Line        int    `json:"line"`
}

// Merged is one finding after the cross-pass merge.
type Merged struct {
	MergeKey  string `json:"merge_key"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	LineEnd   int    `json:"line_end,omitempty"`
	Symbol    string `json:"symbol,omitempty"`
	VulnClass string `json:"vuln_class"`
	Anchor    string `json:"anchor"`

	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Trace       []Step   `json:"trace"`
	Evidence    []Step   `json:"evidence"`
	Sink        Step     `json:"sink"`
	RootCause   string   `json:"root_cause,omitempty"`
	Conditions  string   `json:"conditions,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CWE         []string `json:"cwe,omitempty"`

	Variants    []Variant `json:"variants"`
	HitPasses   []string  `json:"hit_passes"`
	Hits        int       `json:"hits"`
	Passes      int       `json:"passes"`         // effective passes (denominator)
	PassesPlan  int       `json:"passes_planned"` // planned passes
	DiffRelated bool      `json:"diff_related"`
	Priority    float64   `json:"priority"`
	ShardID     string    `json:"shard_id,omitempty"`
}

// MergedFile is merged.json.
type MergedFile struct {
	AuditID    string   `json:"audit_id"`
	MergedAt   string   `json:"merged_at"`
	Effective  int      `json:"effective_passes"`
	Planned    int      `json:"planned_passes"`
	Candidates int      `json:"candidates"`
	Items      []Merged `json:"items"`
}

// Shard is verify/<id>/shard.json.
type Shard struct {
	ShardID   string   `json:"shard_id"`
	MergeKeys []string `json:"merge_keys"`
	Status    string   `json:"status"` // pending | running | done | failed
	Owner     string   `json:"owner,omitempty"`
	StartedAt string   `json:"started_at,omitempty"`
	LastSeen  string   `json:"last_seen,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Prompt    string   `json:"prompt,omitempty"`
}

// Refined is what a verifier may sharpen.
type Refined struct {
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Trace       []Step `json:"trace,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// SeverityOverride is the verifier's own severity.
type SeverityOverride struct {
	Overall string `json:"overall"`
	Reason  string `json:"reason"`
}

// Verdict is verify/<shard>/verdicts/<merge_key>.json.
type Verdict struct {
	MergeKey        string            `json:"merge_key"`
	ShardID         string            `json:"shard_id"`
	Verdict         string            `json:"verdict"` // confirmed | rejected | inconclusive
	Reason          string            `json:"reason"`
	Reachability    string            `json:"reachability"`
	Evidence        []Step            `json:"evidence"`
	CounterEvidence []Step            `json:"counter_evidence"`
	Severity        *SeverityOverride `json:"severity,omitempty"`
	Refined         *Refined          `json:"refined,omitempty"`
	At              string            `json:"at"`
}

// ---- result ----

// ResultItem is one finding with its final class.
type ResultItem struct {
	MergeKey       string   `json:"merge_key"`
	StableKey      string   `json:"stable_key"`
	Class          string   `json:"class"` // confirmed | needs_validation | excluded
	Basis          string   `json:"basis"` // verified | multi_hit_unverified | single_hit | verifier_disagrees | rejected | not_in_diff
	Reason         string   `json:"reason,omitempty"`
	BaselineStatus string   `json:"baseline_status,omitempty"` // for confirmed: new | reopened | still_present
	Reopened       bool     `json:"reopened,omitempty"`
	Hits           int      `json:"hits"`
	Passes         int      `json:"passes"`
	Verdict        string   `json:"verdict,omitempty"`         // confirmed | rejected | inconclusive | not_run
	Suppressed     bool     `json:"suppressed,omitempty"`      // the user excluded this finding earlier
	ContentChanged bool     `json:"content_changed,omitempty"` // still present, but its published content differs from before
	Merged         *Merged  `json:"merged"`
	Verification   *Verdict `json:"verification,omitempty"`
}

// FixedItem is a baseline entry this audit found fixed.
type FixedItem struct {
	StableKey string `json:"stable_key"`
	File      string `json:"file"`
	Title     string `json:"title"`
	Reason    string `json:"reason"` // file_missing | anchor_gone
	// Suppressed: the user excluded this finding; the baseline records the fix but nothing is published.
	Suppressed bool `json:"suppressed,omitempty"`
}

// NotRedetected is a baseline entry the audit covered, did not re-detect, and that is still in the source.
type NotRedetected struct {
	StableKey string `json:"stable_key"`
	File      string `json:"file"`
	Title     string `json:"title"`
}

// Result is result.json.
type Result struct {
	AuditID       string          `json:"audit_id"`
	FinalizedAt   string          `json:"finalized_at"`
	Items         []ResultItem    `json:"items"`
	Fixed         []FixedItem     `json:"fixed"`
	NotRedetected []NotRedetected `json:"not_redetected"`
	Counts        Counts          `json:"counts"`
}
