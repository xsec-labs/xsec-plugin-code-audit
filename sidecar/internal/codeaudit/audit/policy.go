package audit

// Tunable limits. Everything that decides how many passes run, what counts as confirmed and when a finding is
// called fixed lives here so a change is one edit.
const (
	DefaultPasses      = 8
	MaxPasses          = 32
	DefaultConcurrent  = 4
	DefaultVerifyLimit = 60
	ShardSize          = 5

	// Candidate limits per pass.
	MaxCandidatesPerPass = 100
	MaxCandidatesPerCall = 20
	MaxCandidateBytes    = 2 << 20
	MaxTraceSteps        = 12
	MaxEvidenceSteps     = 6
	MaxCoverageEntries   = 500

	// Merging: candidates of the same file and class whose sink lines are this close are one finding.
	MergeLineDistance = 6
	// Baseline matching: the same file and class within this many lines of an unclaimed baseline entry.
	BaselineLineDistance = 10

	// Classification.
	MultiHitMin         = 2   // hits that make an unverified finding confirmed
	DisagreeMinHits     = 3   // a rejection by the verifier is disputed when this many passes hit it ...
	DisagreeMinFraction = 0.3 // ... and at least this share of the effective passes

	// A pass that has not called any tool for this long and never finished is lost.
	PassLostAfterMinutes = 30

	// Planning: share of passes per kind.
	GlobalShare = 0.15
	ClassShare  = 0.35
	MaxGlobal   = 6

	// Scanning for the plan.
	ScanMaxFiles = 200000
	ScanBudgetMs = 5000

	// Evidence pack size.
	EvidencePackBytes = 12 << 10
)

// Stages of an audit.
const (
	StagePlanned    = "planned"
	StageHunting    = "hunting"
	StageMerging    = "merging"
	StageVerifying  = "verifying"
	StageFinalizing = "finalizing"
	StagePublishing = "publishing"
	StageComplete   = "complete"
	StageStopped    = "stopped"
	StageFailed     = "failed"
)

// Pass statuses.
const (
	PassPending = "pending"
	PassRunning = "running"
	PassDone    = "done"
	PassPartial = "partial"
	PassFailed  = "failed"
	PassLost    = "lost"
)

// Triggers.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
	TriggerMonitor  = "monitor"
)

// Baseline statuses of a finding in one audit.
const (
	BaselineNew          = "new"
	BaselineReopened     = "reopened"
	BaselineStillPresent = "still_present"
	BaselineFixed        = "fixed"
)

// Classes of an audit's result.
const (
	ClassConfirmed       = "confirmed"
	ClassNeedsValidation = "needs_validation"
	ClassExcluded        = "excluded"
)

// Tool names the host puts on the allow lists of the background tasks. They are constants so the host never
// copies names.
var (
	// PassToolAllow are the plugin tools of a hunting pass (on top of read-only file and search tools).
	PassToolAllow = []string{
		"code_audit_pass_start", "code_audit_candidate_put", "code_audit_coverage_put", "code_audit_pass_finish", "code_audit_pass_status",
	}
	// VerifyToolAllow are the plugin tools of a verification shard.
	VerifyToolAllow = []string{
		"code_audit_verify_next", "code_audit_verify_put", "code_audit_verify_finish", "code_audit_candidate_peek",
	}
)
