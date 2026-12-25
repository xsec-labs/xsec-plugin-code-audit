package tools

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/audit"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/jsonv"
)

// The v2 tools: background batch audits. Passes and verification shards call the first group; the read tools are
// for foreground sessions. Merging, finalizing and publishing are done by the host through package audit, not here.

func (c *Call) eng() *audit.Engine { return audit.NewEngine(c.Env.Store, c.Env.Now) }

func wrapAudit(err error) error {
	var ae *audit.Error
	if errors.As(err, &ae) {
		return &Error{Msg: ae.Msg}
	}
	return err
}

// decodeArg decodes a JSON argument into v, rejecting unknown fields.
func (c *Call) decodeArg(name string, v any) error {
	a := c.Args.Get(name)
	if a == nil || a.Kind == jsonv.Null {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(jsonv.Marshal(a, "")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf("%s: %v", name, err)
	}
	return nil
}

type stepIn struct {
	Kind        string `json:"kind"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Description string `json:"description"`
}

func steps(in []stepIn) []audit.Step {
	out := make([]audit.Step, 0, len(in))
	for _, s := range in {
		out = append(out, audit.Step{Kind: s.Kind, File: s.File, Line: s.Line, Description: s.Description})
	}
	return out
}

type candidateIn struct {
	LocalID     string   `json:"local_id"`
	VulnClass   string   `json:"vuln_class"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	LineEnd     int      `json:"line_end"`
	Symbol      string   `json:"symbol"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Trace       []stepIn `json:"trace"`
	Evidence    []stepIn `json:"evidence"`
	RootCause   string   `json:"root_cause"`
	Conditions  string   `json:"conditions"`
	Remediation string   `json:"remediation"`
	CWE         []string `json:"cwe"`
}

func (c *Call) auditPass() (auditID, passID string, err error) {
	if auditID, err = c.str("audit_id", true); err != nil {
		return
	}
	passID, err = c.str("pass_id", true)
	return
}

func passStart() *Tool {
	return &Tool{
		Name: "code_audit_pass_start",
		Description: "Start (or retry) your pass of a background audit. Returns your assignment: the target, scope, the directories or vulnerability classes you cover, the reading strategy seed and the limits. " +
			"Call this first, with the audit_id and pass_id from your instructions.",
		Schema:     schemaPassStart,
		ParentOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "pass_id"); err != nil {
				return nil, err
			}
			aid, pid, err := c.auditPass()
			if err != nil {
				return nil, err
			}
			asg, err := c.eng().PassStart(c.Identity.ProjectID, aid, pid, c.Identity.AssignmentID)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "assignment": asg}, nil
		},
	}
}

func candidatePut() *Tool {
	return &Tool{
		Name: "code_audit_candidate_put",
		Description: "Record suspected vulnerabilities of your pass (at most 20 per call, 100 per pass). Every file and line is checked against the source and frozen as a snippet. " +
			"Valid candidates are stored and invalid ones come back with the reason; send the same local_id again to replace one.",
		Schema:     schemaCandidatePut,
		ParentOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "pass_id", "candidates"); err != nil {
				return nil, err
			}
			aid, pid, err := c.auditPass()
			if err != nil {
				return nil, err
			}
			var in []candidateIn
			if v := c.Args.Get("candidates"); v == nil || !v.IsArray() {
				return nil, errf("candidates: required array")
			}
			if err := c.decodeArg("candidates", &in); err != nil {
				return nil, err
			}
			cands := make([]audit.Candidate, 0, len(in))
			for _, x := range in {
				cands = append(cands, audit.Candidate{LocalID: x.LocalID, VulnClass: x.VulnClass, Title: x.Title, Description: x.Description, File: x.File,
					Line: x.Line, LineEnd: x.LineEnd, Symbol: x.Symbol, Severity: x.Severity, Confidence: x.Confidence, Trace: steps(x.Trace),
					Evidence: steps(x.Evidence), RootCause: x.RootCause, Conditions: x.Conditions, Remediation: x.Remediation, CWE: x.CWE})
			}
			res, err := c.eng().PutCandidates(c.Identity.ProjectID, aid, pid, c.Identity.AssignmentID, cands)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "accepted": res.Accepted, "rejected": res.Rejected, "total": res.Total}, nil
		},
	}
}

func coveragePutTool() *Tool {
	return &Tool{
		Name:        "code_audit_coverage_put",
		Description: "Report which files or directories your pass reviewed (reviewed / partial / skipped). The result decides whether a later audit may call a vulnerability fixed, so be accurate. Entries replace earlier ones with the same path.",
		Schema:      schemaCoveragePut,
		ParentOnly:  true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "pass_id", "entries"); err != nil {
				return nil, err
			}
			aid, pid, err := c.auditPass()
			if err != nil {
				return nil, err
			}
			var in []audit.CoverageEntry
			if v := c.Args.Get("entries"); v == nil || !v.IsArray() {
				return nil, errf("entries: required array")
			}
			if err := c.decodeArg("entries", &in); err != nil {
				return nil, err
			}
			n, err := c.eng().PutCoverage(c.Identity.ProjectID, aid, pid, c.Identity.AssignmentID, in)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "entries": n}, nil
		},
	}
}

func passFinish() *Tool {
	return &Tool{
		Name:        "code_audit_pass_finish",
		Description: "End your pass: done (read everything assigned), partial (say why in summary) or failed. Call it exactly once, last.",
		Schema:      schemaPassFinish,
		ParentOnly:  true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "pass_id", "status", "summary"); err != nil {
				return nil, err
			}
			aid, pid, err := c.auditPass()
			if err != nil {
				return nil, err
			}
			status, err := c.enum("status", true, audit.PassDone, audit.PassPartial, audit.PassFailed)
			if err != nil {
				return nil, err
			}
			summary, err := c.str("summary", false)
			if err != nil {
				return nil, err
			}
			ps, err := c.eng().PassFinish(c.Identity.ProjectID, aid, pid, c.Identity.AssignmentID, status, summary)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "status": ps.Status, "candidates": ps.Candidates}, nil
		},
	}
}

func passStatusTool() *Tool {
	return &Tool{
		Name:        "code_audit_pass_status",
		Description: "Status of one pass: state, attempt, candidate count and remaining capacity.",
		Schema:      schemaPassStart,
		ReadOnly:    true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "pass_id"); err != nil {
				return nil, err
			}
			aid, pid, err := c.auditPass()
			if err != nil {
				return nil, err
			}
			v, err := c.eng().PassStatus(c.Identity.ProjectID, aid, pid)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "pass": v, "remaining": audit.MaxCandidatesPerPass - v.Candidates}, nil
		},
	}
}

func (c *Call) auditShard() (auditID, shardID string, err error) {
	if auditID, err = c.str("audit_id", true); err != nil {
		return
	}
	shardID, err = c.str("shard_id", true)
	return
}

func verifyNext() *Tool {
	return &Tool{
		Name:        "code_audit_verify_next",
		Description: "Verification shard: get the next reported vulnerability that has no verdict yet. Try to refute it. Returns {done:true} when your shard is finished.",
		Schema:      schemaVerifyNext,
		ParentOnly:  true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "shard_id"); err != nil {
				return nil, err
			}
			aid, sid, err := c.auditShard()
			if err != nil {
				return nil, err
			}
			r, err := c.eng().VerifyNext(c.Identity.ProjectID, aid, sid, c.Identity.AssignmentID)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "done": r.Done, "item": r.Item, "remaining": r.Remaining}, nil
		},
	}
}

type severityIn struct {
	Overall string `json:"overall"`
	Reason  string `json:"reason"`
}

type refinedIn struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Trace       []stepIn `json:"trace"`
	Remediation string   `json:"remediation"`
}

func verifyPut() *Tool {
	return &Tool{
		Name: "code_audit_verify_put",
		Description: "Verification shard: give your verdict for one finding. confirmed needs evidence (file, line, description); rejected needs counter_evidence showing what stops the attack; " +
			"inconclusive when you cannot tell. reason is at least 20 bytes. A later call for the same merge_key replaces the earlier verdict.",
		Schema:     schemaVerifyPut,
		ParentOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "shard_id", "merge_key", "verdict", "reason", "reachability", "evidence", "counter_evidence", "severity", "refined"); err != nil {
				return nil, err
			}
			aid, sid, err := c.auditShard()
			if err != nil {
				return nil, err
			}
			in := audit.VerifyPutInput{}
			if in.MergeKey, err = c.str("merge_key", true); err != nil {
				return nil, err
			}
			if in.Verdict, err = c.enum("verdict", true, "confirmed", "rejected", "inconclusive"); err != nil {
				return nil, err
			}
			if in.Reason, err = c.str("reason", true); err != nil {
				return nil, err
			}
			if in.Reachability, err = c.enum("reachability", false, "reachable", "conditional", "unreachable", "unknown"); err != nil {
				return nil, err
			}
			var ev, cev []stepIn
			var sev *severityIn
			var ref *refinedIn
			if err := c.decodeArg("evidence", &ev); err != nil {
				return nil, err
			}
			if err := c.decodeArg("counter_evidence", &cev); err != nil {
				return nil, err
			}
			if err := c.decodeArg("severity", &sev); err != nil {
				return nil, err
			}
			if err := c.decodeArg("refined", &ref); err != nil {
				return nil, err
			}
			in.Evidence, in.CounterEvidence = steps(ev), steps(cev)
			if sev != nil {
				in.Severity = &audit.SeverityOverride{Overall: sev.Overall, Reason: sev.Reason}
			}
			if ref != nil {
				in.Refined = &audit.Refined{Title: ref.Title, Description: ref.Description, Trace: steps(ref.Trace), Remediation: ref.Remediation}
			}
			if err := c.eng().VerifyPut(c.Identity.ProjectID, aid, sid, c.Identity.AssignmentID, in); err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "merge_key": in.MergeKey, "verdict": in.Verdict}, nil
		},
	}
}

func verifyFinish() *Tool {
	return &Tool{
		Name:        "code_audit_verify_finish",
		Description: "End your verification shard. Reports how many findings of the shard still have no verdict.",
		Schema:      schemaVerifyFinish,
		ParentOnly:  true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "shard_id", "summary"); err != nil {
				return nil, err
			}
			aid, sid, err := c.auditShard()
			if err != nil {
				return nil, err
			}
			summary, err := c.str("summary", false)
			if err != nil {
				return nil, err
			}
			left, err := c.eng().VerifyFinish(c.Identity.ProjectID, aid, sid, c.Identity.AssignmentID, summary)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "without_verdict": left}, nil
		},
	}
}

func candidatePeek() *Tool {
	return &Tool{
		Name:        "code_audit_candidate_peek",
		Description: "Read a window of the audited source (repository-relative file, a line, a radius up to 40 lines each way). Read-only and confined to the repository.",
		Schema:      schemaPeek,
		ReadOnly:    true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "file", "line", "radius"); err != nil {
				return nil, err
			}
			aid, err := c.str("audit_id", true)
			if err != nil {
				return nil, err
			}
			file, err := c.str("file", true)
			if err != nil {
				return nil, err
			}
			line, err := c.intArg("line", 0, 1, 10000000)
			if err != nil || line == 0 {
				return nil, errf("line: required integer")
			}
			radius, err := c.intArg("radius", 12, 1, 40)
			if err != nil {
				return nil, err
			}
			r, err := c.eng().Peek(c.Identity.ProjectID, aid, file, line, radius)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "peek": r}, nil
		},
	}
}

// ---- reads ----

func auditList() *Tool {
	return &Tool{
		Name:        "code_audit_audit_list",
		Description: "List this project's background audits, newest first: stage, trigger, pass counts and result counts.",
		Schema:      schemaAuditList,
		ReadOnly:    true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("repo", "limit"); err != nil {
				return nil, err
			}
			repo, err := c.str("repo", false)
			if err != nil {
				return nil, err
			}
			limit, err := c.intArg("limit", 20, 1, 200)
			if err != nil {
				return nil, err
			}
			list, err := c.eng().ListAudits(c.Identity.ProjectID, repo, limit)
			if err != nil {
				return nil, err
			}
			rows := make([]map[string]any, 0, len(list))
			for _, a := range list {
				rows = append(rows, map[string]any{"audit_id": a.AuditID, "repo": a.Repo, "target": a.Target, "trigger": a.Trigger, "stage": a.Stage,
					"created_at": a.CreatedAt, "passes": a.Config.Passes, "counts": a.Counts, "scope": a.Config.Scope.Mode})
			}
			return map[string]any{"ok": true, "audits": rows}, nil
		},
	}
}

func auditGet() *Tool {
	return &Tool{
		Name:        "code_audit_audit_get",
		Description: "One background audit: configuration, stage, every pass and verification shard with its status, and the result counts once finalized.",
		Schema:      schemaAuditGet,
		ReadOnly:    true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id"); err != nil {
				return nil, err
			}
			aid, err := c.str("audit_id", true)
			if err != nil {
				return nil, err
			}
			v, err := c.eng().GetAudit(c.Identity.ProjectID, aid)
			if err != nil {
				return nil, wrapAudit(err)
			}
			// the per-pass prompts are long and the reader does not need them
			for i := range v.Audit.Plan.Passes {
				v.Audit.Plan.Passes[i].Prompt = ""
			}
			for i := range v.Shards {
				v.Shards[i].Prompt = ""
			}
			return map[string]any{"ok": true, "audit": v.Audit, "passes": v.Passes, "shards": v.Shards, "result": v.Result}, nil
		},
	}
}

func vulnList() *Tool {
	return &Tool{
		Name: "code_audit_vuln_list",
		Description: "The project's code-audit vulnerabilities (the baseline across audits): title, location, severity, hits like 6/20, and baseline status new / still_present / fixed. " +
			"Filter by repo, baseline status, severity or text.",
		Schema:   schemaVulnList,
		ReadOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("repo", "baseline", "severity", "query", "limit", "offset"); err != nil {
				return nil, err
			}
			f := audit.VulnFilter{}
			var err error
			if f.Repo, err = c.str("repo", false); err != nil {
				return nil, err
			}
			if f.Baseline, err = c.enum("baseline", false, "new", "still_present", "fixed", "all"); err != nil {
				return nil, err
			}
			if f.Severity, err = c.enum("severity", false, severities...); err != nil {
				return nil, err
			}
			if f.Query, err = c.str("query", false); err != nil {
				return nil, err
			}
			if f.Limit, err = c.intArg("limit", 200, 1, 500); err != nil {
				return nil, err
			}
			if f.Offset, err = c.intArg("offset", 0, 0, 100000); err != nil {
				return nil, err
			}
			rows, total, err := c.eng().ListVulns(c.Identity.ProjectID, f)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "total": total, "vulns": rows}, nil
		},
	}
}

func vulnGet() *Tool {
	return &Tool{
		Name:        "code_audit_vuln_get",
		Description: "One code-audit vulnerability in full: location, description, call chain with source snippets, verification, history across audits and the linked project finding.",
		Schema:      schemaStableKey,
		ReadOnly:    true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("stable_key"); err != nil {
				return nil, err
			}
			k, err := c.str("stable_key", true)
			if err != nil {
				return nil, err
			}
			v, err := c.eng().GetVuln(c.Identity.ProjectID, k)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "vuln": v}, nil
		},
	}
}

func evidencePack() *Tool {
	return &Tool{
		Name: "code_audit_evidence_pack",
		Description: "The evidence of one code-audit vulnerability as text and fields (location, frozen source around the sink, call chain, verification, remediation). " +
			"Use it to reproduce or fix the vulnerability in this conversation; `snapshot.stale` says the file changed since the audit.",
		Schema:   schemaStableKey,
		ReadOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("stable_key"); err != nil {
				return nil, err
			}
			k, err := c.str("stable_key", true)
			if err != nil {
				return nil, err
			}
			p, err := c.eng().EvidencePack(c.Identity.ProjectID, k)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "pack": p}, nil
		},
	}
}

func publishNext() *Tool {
	return &Tool{
		Name: "code_audit_publish_next",
		Description: "Next finding of a finished audit to write into the project's findings: `args` are the arguments of xsec_finding_upsert for op upsert/touch. " +
			"After writing, call code_audit_publish_ack. {done:true} when nothing is left.",
		Schema:     schemaPublishNext,
		ParentOnly: true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id"); err != nil {
				return nil, err
			}
			aid, err := c.str("audit_id", true)
			if err != nil {
				return nil, err
			}
			if _, err := c.eng().LoadAudit(c.Identity.ProjectID, aid); err != nil {
				return nil, wrapAudit(err)
			}
			it, left, err := c.eng().PublishNext(c.Identity.ProjectID, aid)
			if err != nil {
				return nil, wrapAudit(err)
			}
			if it == nil {
				return map[string]any{"ok": true, "done": true}, nil
			}
			return map[string]any{"ok": true, "done": false, "remaining": left, "stable_key": it.StableKey, "op": it.Op, "args": it.Payload}, nil
		},
	}
}

func publishAck() *Tool {
	return &Tool{
		Name:        "code_audit_publish_ack",
		Description: "Record that a queue item was written: the project finding id goes into the baseline.",
		Schema:      schemaPublishAck,
		ParentOnly:  true,
		Handler: func(c *Call) (any, error) {
			if err := c.strictKeys("audit_id", "stable_key", "finding_id", "status"); err != nil {
				return nil, err
			}
			aid, err := c.str("audit_id", true)
			if err != nil {
				return nil, err
			}
			k, err := c.str("stable_key", true)
			if err != nil {
				return nil, err
			}
			fid, err := c.str("finding_id", false)
			if err != nil {
				return nil, err
			}
			st, err := c.str("status", false)
			if err != nil {
				return nil, err
			}
			left, err := c.eng().PublishAck(c.Identity.ProjectID, aid, k, fid, st)
			if err != nil {
				return nil, wrapAudit(err)
			}
			return map[string]any{"ok": true, "remaining": left}, nil
		},
	}
}
