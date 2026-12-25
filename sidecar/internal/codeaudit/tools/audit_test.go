package tools

import (
	"strings"
	"testing"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/audit"
	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/hostctx"
)

func (h *harness) createAudit(passes int) *audit.Audit {
	h.t.Helper()
	a, err := audit.NewEngine(h.env.Store, h.env.Now).Create(audit.CreateInput{Project: "proj-1", Target: h.target, Passes: passes})
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

func TestAuditV2ToolFlow(t *testing.T) {
	h := newHarness(t)
	a := h.createAudit(2)
	p1, p2 := a.Plan.Passes[0].PassID, a.Plan.Passes[1].PassID

	got := h.must("code_audit_pass_start", map[string]any{"audit_id": a.AuditID, "pass_id": p1})
	asg := got["assignment"].(map[string]any)
	if asg["target"] != h.target || asg["pass_id"] != p1 {
		t.Fatalf("assignment = %v", asg)
	}
	cand := func(id string, line int) map[string]any {
		return map[string]any{"local_id": id, "vuln_class": "injection", "title": "t " + id, "description": "d", "file": "src/handler.c", "line": line,
			"severity": "high", "confidence": "medium",
			"trace": []map[string]any{{"kind": "entrypoint", "file": "src/model.c", "line": 3, "description": "in"}, {"kind": "sink", "file": "src/handler.c", "line": line}}}
	}
	put := h.must("code_audit_candidate_put", map[string]any{"audit_id": a.AuditID, "pass_id": p1, "candidates": []any{cand("a", 10), cand("bad-line", 400)}})
	if len(put["accepted"].([]any)) != 1 || len(put["rejected"].([]any)) != 1 {
		t.Fatalf("put = %v", put)
	}
	// unknown keys and wrong types are refused
	if _, ok := h.call("code_audit_candidate_put", map[string]any{"audit_id": a.AuditID, "pass_id": p1, "candidates": []any{map[string]any{"local_id": "x", "bogus": 1}}}); ok {
		t.Fatal("unknown candidate field accepted")
	}
	if _, ok := h.call("code_audit_candidate_put", map[string]any{"audit_id": a.AuditID, "pass_id": p1, "candidates": "nope"}); ok {
		t.Fatal("non-array candidates accepted")
	}
	h.must("code_audit_coverage_put", map[string]any{"audit_id": a.AuditID, "pass_id": p1, "entries": []any{map[string]any{"path": "src", "status": "reviewed"}}})
	h.must("code_audit_pass_finish", map[string]any{"audit_id": a.AuditID, "pass_id": p1, "status": "done", "summary": "ok"})
	h.must("code_audit_pass_start", map[string]any{"audit_id": a.AuditID, "pass_id": p2})
	h.must("code_audit_candidate_put", map[string]any{"audit_id": a.AuditID, "pass_id": p2, "candidates": []any{cand("b", 11)}})
	h.must("code_audit_pass_finish", map[string]any{"audit_id": a.AuditID, "pass_id": p2, "status": "done"})
	st := h.must("code_audit_pass_status", map[string]any{"audit_id": a.AuditID, "pass_id": p2})
	if st["remaining"].(float64) != float64(audit.MaxCandidatesPerPass-1) {
		t.Fatalf("status = %v", st)
	}

	// the host merges in process
	eng := audit.NewEngine(h.env.Store, h.env.Now)
	mr, err := eng.Merge("proj-1", a.AuditID)
	if err != nil || mr.Merged != 1 || len(mr.Shards) != 1 {
		t.Fatalf("merge: %+v %v", mr, err)
	}
	nx := h.must("code_audit_verify_next", map[string]any{"audit_id": a.AuditID, "shard_id": "s01"})
	item := nx["item"].(map[string]any)
	if _, leaked := item["hits"]; leaked {
		t.Fatal("the verifier must not see the hit count")
	}
	key := item["merge_key"].(string)
	if _, ok := h.call("code_audit_verify_put", map[string]any{"audit_id": a.AuditID, "shard_id": "s01", "merge_key": key, "verdict": "confirmed", "reason": "too short"}); ok {
		t.Fatal("a confirmation without evidence was accepted")
	}
	h.must("code_audit_verify_put", map[string]any{"audit_id": a.AuditID, "shard_id": "s01", "merge_key": key, "verdict": "confirmed",
		"reason": "the argument reaches the query unescaped", "reachability": "reachable",
		"evidence": []any{map[string]any{"file": "src/handler.c", "line": 10, "description": "concatenated"}}})
	peek := h.must("code_audit_candidate_peek", map[string]any{"audit_id": a.AuditID, "file": "src/handler.c", "line": 10, "radius": 2})
	if !strings.Contains(peek["peek"].(map[string]any)["file"].(string), "handler.c") {
		t.Fatalf("peek = %v", peek)
	}
	if _, ok := h.call("code_audit_candidate_peek", map[string]any{"audit_id": a.AuditID, "file": "../../etc/passwd", "line": 1}); ok {
		t.Fatal("peek left the repository")
	}
	fin := h.must("code_audit_verify_finish", map[string]any{"audit_id": a.AuditID, "shard_id": "s01"})
	if fin["without_verdict"].(float64) != 0 {
		t.Fatalf("finish = %v", fin)
	}
	if _, err := eng.Finalize("proj-1", a.AuditID); err != nil {
		t.Fatal(err)
	}

	// reads and the agent-driven publish path
	list := h.must("code_audit_audit_list", map[string]any{})
	if len(list["audits"].([]any)) != 1 {
		t.Fatalf("audits = %v", list)
	}
	get := h.must("code_audit_audit_get", map[string]any{"audit_id": a.AuditID})
	if get["audit"].(map[string]any)["stage"] != "publishing" {
		t.Fatalf("audit = %v", get["audit"])
	}
	vl := h.must("code_audit_vuln_list", map[string]any{"baseline": "new"})
	vulns := vl["vulns"].([]any)
	if len(vulns) != 1 || vulns[0].(map[string]any)["hits_text"] != "2/2" {
		t.Fatalf("vulns = %v", vl)
	}
	pack := h.must("code_audit_evidence_pack", map[string]any{"stable_key": key})
	if !strings.Contains(pack["pack"].(map[string]any)["markdown"].(string), "src/handler.c") {
		t.Fatalf("pack = %v", pack)
	}
	pn := h.must("code_audit_publish_next", map[string]any{"audit_id": a.AuditID})
	if pn["done"] != false || pn["args"].(map[string]any)["fingerprint"] != "ca:"+key {
		t.Fatalf("publish_next = %v", pn)
	}
	h.must("code_audit_publish_ack", map[string]any{"audit_id": a.AuditID, "stable_key": key, "finding_id": "fnd_9", "status": "open"})
	if pn := h.must("code_audit_publish_next", map[string]any{"audit_id": a.AuditID}); pn["done"] != true {
		t.Fatalf("queue should be empty: %v", pn)
	}
	vg := h.must("code_audit_vuln_get", map[string]any{"stable_key": key})
	if vg["vuln"].(map[string]any)["finding_id"] != "fnd_9" {
		t.Fatalf("vuln = %v", vg["vuln"])
	}
}

func TestAuditV2RolesAndProjects(t *testing.T) {
	h := newHarness(t)
	a := h.createAudit(2)
	p := a.Plan.Passes[0].PassID
	h.role = "sub"
	if _, ok := h.call("code_audit_pass_start", map[string]any{"audit_id": a.AuditID, "pass_id": p}); ok {
		t.Fatal("a sub-agent started a pass")
	}
	if _, ok := h.call("code_audit_audit_list", map[string]any{}); !ok {
		t.Fatal("a sub-agent may read")
	}
	// another project cannot see or touch this audit
	h.role = "parent"
	h.env.Host = hostFunc(func() hostctx.Identity { return hostctx.Identity{ProjectID: "other", Role: "parent"} })
	if _, ok := h.call("code_audit_pass_start", map[string]any{"audit_id": a.AuditID, "pass_id": p}); ok {
		t.Fatal("another project started a pass")
	}
	if out, _ := h.call("code_audit_audit_list", map[string]any{}); len(out["audits"].([]any)) != 0 {
		t.Fatalf("audits leak across projects: %v", out)
	}
	// a pass bound to one assignment refuses another
	h.env.Host = hostFunc(func() hostctx.Identity {
		return hostctx.Identity{ProjectID: "proj-1", Role: "parent", AssignmentID: "asg-1"}
	})
	h.must("code_audit_pass_start", map[string]any{"audit_id": a.AuditID, "pass_id": p})
	h.env.Host = hostFunc(func() hostctx.Identity {
		return hostctx.Identity{ProjectID: "proj-1", Role: "parent", AssignmentID: "asg-2"}
	})
	if _, ok := h.call("code_audit_pass_finish", map[string]any{"audit_id": a.AuditID, "pass_id": p, "status": "done"}); ok {
		t.Fatal("another assignment finished the pass")
	}
}

func TestAuditToolNamesAreUniqueAndAllowListsExist(t *testing.T) {
	names := map[string]bool{}
	for _, tl := range All() {
		if names[tl.Name] {
			t.Fatalf("duplicate tool %s", tl.Name)
		}
		names[tl.Name] = true
	}
	for _, n := range append(append([]string{}, audit.PassToolAllow...), audit.VerifyToolAllow...) {
		if !names[n] {
			t.Fatalf("allow list names a tool that does not exist: %s", n)
		}
	}
}
