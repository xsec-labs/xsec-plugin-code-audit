package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/store"
)

const dbGo = `package app

import "database/sql"

func find(db *sql.DB, id string) {
	row := db.Query("SELECT * FROM users WHERE id = " + id)
	_ = row
}
`

const webGo = `package app

func render(w Writer, name string) {
	w.Write("<h1>" + name + "</h1>")
}
`

const utilGo = `package lib

func Add(a, b int) int { return a + b }
`

type fixture struct {
	t      *testing.T
	root   string
	target string
	e      *Engine
	clock  time.Time
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "shop")
	write(t, filepath.Join(target, "app", "db.go"), dbGo)
	write(t, filepath.Join(target, "app", "web.go"), webGo)
	write(t, filepath.Join(target, "lib", "util.go"), utilGo)
	s, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, root: root, target: target, clock: time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)}
	f.e = NewEngine(s, func() time.Time { f.clock = f.clock.Add(time.Second); return f.clock })
	return f
}

func (f *fixture) create(passes int) *Audit {
	f.t.Helper()
	a, err := f.e.Create(CreateInput{Project: "proj", Target: f.target, Passes: passes, SourceRef: SourceRef{Commit: "abc1234"}})
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func cand(id, class, file string, line int, sev string) Candidate {
	return Candidate{LocalID: id, VulnClass: class, Title: "issue " + id, Description: "something is wrong with " + id, File: file, Line: line,
		Severity: sev, Confidence: "medium"}
}

// runPass starts a pass, puts the candidates, and finishes it.
func (f *fixture) runPass(a *Audit, passID, status string, cs ...Candidate) {
	f.t.Helper()
	if _, err := f.e.PassStart("proj", a.AuditID, passID, ""); err != nil {
		f.t.Fatal(err)
	}
	if len(cs) > 0 {
		res, err := f.e.PutCandidates("proj", a.AuditID, passID, "", cs)
		if err != nil {
			f.t.Fatal(err)
		}
		if len(res.Rejected) > 0 {
			f.t.Fatalf("rejected: %+v", res.Rejected)
		}
	}
	if _, err := f.e.PassFinish("proj", a.AuditID, passID, "", status, "ok"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) verify(a *Audit, key, verdict string, ev bool) {
	f.t.Helper()
	in := VerifyPutInput{MergeKey: key, Verdict: verdict, Reason: "read the code path and checked the validators", Reachability: "reachable"}
	step := []Step{{File: "app/db.go", Line: 6, Description: "the query is built here"}}
	if verdict == "confirmed" {
		in.Evidence = step
	}
	if verdict == "rejected" {
		in.CounterEvidence = step
	}
	_ = ev
	mf, err := f.e.LoadMerged("proj", a.AuditID)
	if err != nil {
		f.t.Fatal(err)
	}
	shard := ""
	for _, m := range mf.Items {
		if m.MergeKey == key {
			shard = m.ShardID
		}
	}
	if err := f.e.VerifyPut("proj", a.AuditID, shard, "", in); err != nil {
		f.t.Fatal(err)
	}
}

func TestPlanAllocationAndDeterminism(t *testing.T) {
	f := newFixture(t)
	in := PlanInput{Target: f.target, Passes: 8}
	p1, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := BuildPlan(in)
	if len(p1.Passes) != 8 {
		t.Fatalf("passes = %d", len(p1.Passes))
	}
	kinds := map[string]int{}
	for i, p := range p1.Passes {
		kinds[p.Kind]++
		if p.PassID != p2.Passes[i].PassID || p.Kind != p2.Passes[i].Kind || strings.Join(p.Units, ",") != strings.Join(p2.Passes[i].Units, ",") {
			t.Fatal("plan is not deterministic")
		}
	}
	if kinds["global"] != 1 || kinds["class"] != 3 || kinds["module"] != 4 {
		t.Fatalf("kinds = %v", kinds)
	}
	if p1.Estimate.Files != 3 || p1.Estimate.EstTokensPerPass <= 0 {
		t.Fatalf("estimate = %+v", p1.Estimate)
	}
	if _, err := BuildPlan(PlanInput{Target: f.target, Passes: 33}); err == nil {
		t.Fatal("33 passes accepted")
	}
	if g, c, m := allocation(3, 11); g != 3 || c != 0 || m != 0 {
		t.Fatalf("n=3: %d %d %d", g, c, m)
	}
	if g, c, m := allocation(32, 11); g+c+m != 32 || g != 5 || c != 11 {
		t.Fatalf("n=32: %d %d %d", g, c, m)
	}
	// more module passes than module units: the extra ones repeat a unit with a new seed
	seeds := false
	for _, p := range p1.Passes {
		seeds = seeds || (p.Kind == "module" && p.Seed > 0)
	}
	if !seeds {
		t.Fatal("expected repeated module passes with seed > 0 on a two-directory repo")
	}
}

func TestEndToEndMergeVerifyBaseline(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	if a.Stage != StagePlanned || !strings.Contains(a.Plan.Passes[0].Prompt, a.AuditID) {
		t.Fatalf("created audit: %+v", a.Stage)
	}
	ids := []string{}
	for _, p := range a.Plan.Passes {
		ids = append(ids, p.PassID)
	}
	// three passes see the SQL injection (one is off by one line), one sees an XSS alone
	f.runPass(a, ids[0], PassDone, cand("sqli", "injection", "app/db.go", 6, "high"))
	f.runPass(a, ids[1], PassDone, cand("a", "injection", "app/db.go", 7, "critical"))
	f.runPass(a, ids[2], PassDone, cand("b", "injection", "app/db.go", 6, "high"), cand("xss", "xss", "app/web.go", 4, "medium"))
	f.runPass(a, ids[3], PassPartial)

	mr, err := f.e.Merge("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if mr.Merged != 2 || mr.Effective != 4 || len(mr.Shards) != 1 {
		t.Fatalf("merge = %+v", mr)
	}
	mf, _ := f.e.LoadMerged("proj", a.AuditID)
	var inj, xss *Merged
	for i := range mf.Items {
		switch mf.Items[i].VulnClass {
		case "injection":
			inj = &mf.Items[i]
		case "xss":
			xss = &mf.Items[i]
		}
	}
	if inj == nil || xss == nil || inj.Hits != 3 || xss.Hits != 1 || inj.Passes != 4 {
		t.Fatalf("merged items: %+v / %+v", inj, xss)
	}
	if inj.Line != 6 {
		t.Fatalf("representative line = %d, want 6", inj.Line)
	}
	// verify: the injection is confirmed, the XSS is inconclusive
	next, err := f.e.VerifyNext("proj", a.AuditID, "s01", "")
	if err != nil || next.Done || next.Item == nil {
		t.Fatalf("verify_next: %+v %v", next, err)
	}
	f.verify(a, inj.MergeKey, "confirmed", true)
	f.verify(a, xss.MergeKey, "inconclusive", false)
	if left, err := f.e.VerifyFinish("proj", a.AuditID, "s01", "", "done"); err != nil || left != 0 {
		t.Fatalf("finish: %d %v", left, err)
	}
	res, err := f.e.Finalize("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Confirmed != 1 || res.Counts.NeedsValidation != 1 || res.Counts.New != 1 {
		t.Fatalf("counts = %+v", res.Counts)
	}
	for _, it := range res.Items {
		switch it.Merged.VulnClass {
		case "injection":
			if it.Class != ClassConfirmed || it.Basis != "verified" || it.BaselineStatus != BaselineNew {
				t.Fatalf("injection: %+v", it)
			}
		case "xss":
			if it.Class != ClassNeedsValidation || it.Basis != "single_hit" {
				t.Fatalf("xss: %+v", it)
			}
		}
	}
	// finalize again: same answer, no duplicate history
	res2, err := f.e.Finalize("proj", a.AuditID)
	if err != nil || res2.FinalizedAt != res.FinalizedAt {
		t.Fatalf("finalize is not repeatable: %v", err)
	}
	q, _ := f.e.PublishQueue("proj", a.AuditID)
	if len(q.Items) != 1 || q.Items[0].Op != OpUpsert || q.Items[0].Payload.Fingerprint != "ca:"+inj.MergeKey || q.Items[0].Payload.LineStart != 6 {
		t.Fatalf("queue = %+v", q.Items)
	}
	if !strings.Contains(q.Items[0].Payload.Description, "3/4") {
		t.Fatalf("description lacks the hit count:\n%s", q.Items[0].Payload.Description)
	}
	if _, err := f.e.PublishAck("proj", a.AuditID, inj.MergeKey, "fnd_1", "open"); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.e.GetAudit("proj", a.AuditID); v.Audit.Stage != StageComplete {
		t.Fatalf("stage = %s", v.Audit.Stage)
	}
	rows, total, _ := f.e.ListVulns("proj", VulnFilter{})
	if total != 1 || rows[0].BaselineStatus != BaselineNew || rows[0].HitsText != "3/4" || rows[0].FindingID != "fnd_1" {
		t.Fatalf("vulns = %+v", rows)
	}
	for _, name := range []string{BundleSummary, BundleNeedsValidation, BundleExcluded, BundleCoverage, BundleReport} {
		if _, err := os.Stat(filepath.Join(f.e.BundleDir("proj", a.AuditID), name)); err != nil {
			t.Fatalf("bundle %s: %v", name, err)
		}
	}

	// ---- second audit: code shifts down two lines, the bug is still there ----
	write(t, filepath.Join(f.target, "app", "db.go"), strings.Replace(dbGo, "func find", "// find a user\n// by id\nfunc find", 1))
	a2 := f.create(4)
	for i, p := range a2.Plan.Passes {
		if i == 0 {
			f.runPass(a2, p.PassID, PassDone, cand("again", "injection", "app/db.go", 8, "high"))
		} else {
			f.runPass(a2, p.PassID, PassDone)
		}
	}
	mr2, err := f.e.Merge("proj", a2.AuditID)
	if err != nil || mr2.Merged != 1 {
		t.Fatalf("merge 2: %+v %v", mr2, err)
	}
	f.verify(a2, f.firstKey(a2), "confirmed", true)
	res3, err := f.e.Finalize("proj", a2.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res3.Counts.StillPresent != 1 || res3.Counts.New != 0 || res3.Items[0].StableKey != inj.MergeKey {
		t.Fatalf("second audit should keep the stable key: %+v", res3.Counts)
	}
	q2, _ := f.e.PublishQueue("proj", a2.AuditID)
	// the line moved and the title changed, so a publisher has content to update: an upsert, not a touch
	if len(q2.Items) != 1 || q2.Items[0].Op != OpUpsert {
		t.Fatalf("queue 2 = %+v", q2.Items)
	}

	// ---- third audit: the line is gone and the passes covered the directory ----
	write(t, filepath.Join(f.target, "app", "db.go"), "package app\n\nfunc find() {}\n")
	a3 := f.create(4)
	for _, p := range a3.Plan.Passes {
		f.runPass(a3, p.PassID, PassDone)
	}
	if _, err := f.e.Merge("proj", a3.AuditID); err != nil {
		t.Fatal(err)
	}
	res4, err := f.e.Finalize("proj", a3.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res4.Counts.Fixed != 1 || res4.Fixed[0].Reason != "anchor_gone" {
		t.Fatalf("third audit: %+v", res4)
	}
	q3, _ := f.e.PublishQueue("proj", a3.AuditID)
	if len(q3.Items) != 1 || q3.Items[0].Op != OpMarkFixed || q3.Items[0].Payload.Status != "fixed" {
		t.Fatalf("queue 3 = %+v", q3.Items)
	}
	rows, _, _ = f.e.ListVulns("proj", VulnFilter{Baseline: "fixed"})
	if len(rows) != 1 {
		t.Fatalf("fixed list = %+v", rows)
	}

	// ---- fourth audit: the bug comes back ----
	write(t, filepath.Join(f.target, "app", "db.go"), dbGo)
	a4 := f.create(4)
	for i, p := range a4.Plan.Passes {
		if i < 2 {
			f.runPass(a4, p.PassID, PassDone, cand("back"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a4, p.PassID, PassDone)
		}
	}
	if _, err := f.e.Merge("proj", a4.AuditID); err != nil {
		t.Fatal(err)
	}
	res5, err := f.e.Finalize("proj", a4.AuditID) // 2 hits, not verified: multi-hit counts as confirmed
	if err != nil {
		t.Fatal(err)
	}
	if res5.Items[0].BaselineStatus != BaselineReopened || res5.Items[0].Basis != "multi_hit_unverified" || res5.Counts.New != 1 {
		t.Fatalf("reopened: %+v", res5.Items[0])
	}
}

func (f *fixture) firstKey(a *Audit) string {
	f.t.Helper()
	mf, err := f.e.LoadMerged("proj", a.AuditID)
	if err != nil || len(mf.Items) == 0 {
		f.t.Fatalf("no merged items: %v", err)
	}
	return mf.Items[0].MergeKey
}

func TestNotRedetectedIsNotFixed(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("x"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	if _, err := f.e.Merge("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	// the next audit reports nothing, but the vulnerable line is still in the file
	a2 := f.create(4)
	for _, p := range a2.Plan.Passes {
		f.runPass(a2, p.PassID, PassDone)
	}
	_, _ = f.e.Merge("proj", a2.AuditID)
	res, err := f.e.Finalize("proj", a2.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Fixed != 0 || len(res.NotRedetected) != 1 {
		t.Fatalf("a missed finding must not be called fixed: %+v", res)
	}
	rows, _, _ := f.e.ListVulns("proj", VulnFilter{})
	if len(rows) != 1 || !rows[0].NotRedetected || rows[0].BaselineStatus != BaselineStillPresent {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestDiffScopeDoesNotFixOtherFiles(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("x"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	_, _ = f.e.Finalize("proj", a.AuditID)
	// delete the file, but run a diff audit that only covers lib/util.go
	_ = os.Remove(filepath.Join(f.target, "app", "db.go"))
	a2, err := f.e.Create(CreateInput{Project: "proj", Target: f.target, Passes: 2, Trigger: TriggerMonitor,
		Scope: Scope{Mode: "diff", ChangedFiles: []string{"lib/util.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range a2.Plan.Passes {
		f.runPass(a2, p.PassID, PassDone)
	}
	_, _ = f.e.Merge("proj", a2.AuditID)
	res, err := f.e.Finalize("proj", a2.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Fixed != 0 {
		t.Fatalf("a diff audit must not decide on files it did not look at: %+v", res.Fixed)
	}
}

func TestCandidateValidationAndLimits(t *testing.T) {
	f := newFixture(t)
	a := f.create(2)
	p := a.Plan.Passes[0].PassID
	if _, err := f.e.PutCandidates("proj", a.AuditID, p, "", []Candidate{cand("x", "xss", "app/web.go", 4, "low")}); err == nil {
		t.Fatal("a pass that was never started accepted candidates")
	}
	if _, err := f.e.PassStart("proj", a.AuditID, p, "task-1"); err != nil {
		t.Fatal(err)
	}
	bad := []Candidate{
		cand("ok", "xss", "app/web.go", 4, "low"),
		cand("nofile", "xss", "app/nope.go", 4, "low"),
		cand("past-end", "xss", "app/web.go", 99, "low"),
		cand("escape", "xss", "../../etc/passwd", 1, "low"),
		cand("badclass", "wat", "app/web.go", 4, "low"),
		cand("blank", "xss", "app/web.go", 2, "low"),
		cand("BAD ID", "xss", "app/web.go", 4, "low"),
	}
	res, err := f.e.PutCandidates("proj", a.AuditID, p, "task-1", bad)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Accepted) != 1 || res.Accepted[0] != "ok" || len(res.Rejected) != 6 {
		t.Fatalf("accepted %v rejected %d: %+v", res.Accepted, len(res.Rejected), res.Rejected)
	}
	// another task cannot write to this pass
	if _, err := f.e.PutCandidates("proj", a.AuditID, p, "task-2", []Candidate{cand("y", "xss", "app/web.go", 4, "low")}); err == nil {
		t.Fatal("a different task wrote into the pass")
	}
	if _, err := f.e.PassStart("proj", a.AuditID, p, "task-2"); err == nil {
		t.Fatal("a different task claimed a running pass")
	}
	// the same task may retry
	asg, err := f.e.PassStart("proj", a.AuditID, p, "task-1")
	if err != nil || asg.Attempt != 2 || asg.Candidates != 1 {
		t.Fatalf("retry: %+v %v", asg, err)
	}
	// same local_id replaces
	c := cand("ok", "xss", "app/web.go", 4, "critical")
	if res, _ := f.e.PutCandidates("proj", a.AuditID, p, "task-1", []Candidate{c}); res.Total != 1 {
		t.Fatalf("replace made a second candidate: %+v", res)
	}
	if _, err := f.e.PassFinish("proj", a.AuditID, p, "task-1", PassDone, "all read"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.PutCandidates("proj", a.AuditID, p, "task-1", []Candidate{cand("z", "xss", "app/web.go", 4, "low")}); err == nil {
		t.Fatal("a finished pass accepted candidates")
	}
	// verdict rules
	if _, err := f.e.Merge("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	key := f.firstKey(a)
	for _, in := range []VerifyPutInput{
		{MergeKey: key, Verdict: "confirmed", Reason: "short"},
		{MergeKey: key, Verdict: "confirmed", Reason: strings.Repeat("r", 30)},
		{MergeKey: key, Verdict: "rejected", Reason: strings.Repeat("r", 30)},
		{MergeKey: key, Verdict: "maybe", Reason: strings.Repeat("r", 30)},
		{MergeKey: key, Verdict: "confirmed", Reason: strings.Repeat("r", 30), Evidence: []Step{{File: "app/web.go", Line: 400}}},
	} {
		if err := f.e.VerifyPut("proj", a.AuditID, "s01", "", in); err == nil {
			t.Fatalf("verdict accepted: %+v", in)
		}
	}
	if err := f.e.VerifyPut("proj", a.AuditID, "s01", "", VerifyPutInput{MergeKey: "m-0000000000000000", Verdict: "inconclusive", Reason: strings.Repeat("r", 30)}); err == nil {
		t.Fatal("a verdict for a finding outside the shard was accepted")
	}
}

func TestVerifierRejectionAndDispute(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	// 3 of 4 passes report the injection; one reports an XSS alone
	for i, p := range a.Plan.Passes {
		switch i {
		case 0, 1, 2:
			f.runPass(a, p.PassID, PassDone, cand("i"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		default:
			f.runPass(a, p.PassID, PassDone, cand("w", "xss", "app/web.go", 4, "medium"))
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	mf, _ := f.e.LoadMerged("proj", a.AuditID)
	for _, m := range mf.Items {
		f.verify(a, m.MergeKey, "rejected", false)
	}
	res, err := f.e.Finalize("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range res.Items {
		switch it.Merged.VulnClass {
		case "injection": // 3 hits of 4 passes: the verifier disagrees with the crowd, a person decides
			if it.Class != ClassNeedsValidation || it.Basis != "verifier_disagrees" {
				t.Fatalf("injection: %+v", it)
			}
		case "xss":
			if it.Class != ClassExcluded {
				t.Fatalf("xss: %+v", it)
			}
		}
	}
}

func TestMergeIsDeterministicAndRepeatable(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		f.runPass(a, p.PassID, PassDone, cand("c"+p.PassID[1:], "injection", "app/db.go", 6+i%2, "high"))
	}
	r1, err := f.e.Merge("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := f.e.Merge("proj", a.AuditID) // after verification started it returns the same
	if err != nil || r1.Merged != r2.Merged || len(r2.Shards) != len(r1.Shards) {
		t.Fatalf("second merge: %+v %v", r2, err)
	}
	if _, err := f.e.PassStart("proj", a.AuditID, a.Plan.Passes[0].PassID, ""); err == nil {
		t.Fatal("a pass started after the merge")
	}
}

func TestLostAndAbortedPasses(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	if _, err := f.e.PassStart("proj", a.AuditID, "p02", ""); err != nil { // never finishes
		t.Fatal(err)
	}
	if err := f.e.PassAbort("proj", a.AuditID, "p03", "task failed"); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Hour)
	mr, err := f.e.Merge("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if mr.Effective != 1 || mr.Planned != 4 {
		t.Fatalf("only the finished pass counts in the denominator: %+v", mr)
	}
	v, _ := f.e.GetAudit("proj", a.AuditID)
	if v.Audit.Counts.PassesDone != 1 || v.Audit.Counts.PassesFailed != 2 {
		t.Fatalf("counts = %+v", v.Audit.Counts)
	}
}

func TestParallelPassesShareTheStore(t *testing.T) {
	f := newFixture(t)
	a := f.create(8)
	var wg sync.WaitGroup
	for _, p := range a.Plan.Passes {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			// each pass has its own engine, as every sidecar process has its own
			s, _ := store.Open(f.root)
			e := NewEngine(s, nil)
			if _, err := e.PassStart("proj", a.AuditID, id, id); err != nil {
				t.Errorf("%s: %v", id, err)
				return
			}
			if _, err := e.PutCandidates("proj", a.AuditID, id, id, []Candidate{cand("c"+id[1:], "injection", "app/db.go", 6, "high")}); err != nil {
				t.Errorf("%s: %v", id, err)
			}
			_, _ = e.PassFinish("proj", a.AuditID, id, id, PassDone, "")
		}(p.PassID)
	}
	wg.Wait()
	mr, err := f.e.Merge("proj", a.AuditID)
	if err != nil || mr.Merged != 1 || mr.Candidates != 8 || mr.Effective != 8 {
		t.Fatalf("merge: %+v %v", mr, err)
	}
	mf, _ := f.e.LoadMerged("proj", a.AuditID)
	if mf.Items[0].Hits != 8 {
		t.Fatalf("hits = %d", mf.Items[0].Hits)
	}
}

func TestEvidencePackAndStale(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("e"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	key := f.firstKey(a)
	f.verify(a, key, "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	p, err := f.e.EvidencePack("proj", key)
	if err != nil {
		t.Fatal(err)
	}
	if p.Snapshot.Stale || !strings.Contains(p.Markdown, "db.Query") || p.Hits != 2 || p.Location.Line != 6 || !strings.Contains(p.Markdown, "2/4") {
		t.Fatalf("pack = %+v\n%s", p, p.Markdown)
	}
	write(t, filepath.Join(f.target, "app", "db.go"), dbGo+"\n// changed\n")
	p, _ = f.e.EvidencePack("proj", key)
	if !p.Snapshot.Stale || !strings.Contains(p.Markdown, "改动过") {
		t.Fatal("a changed file must make the pack stale")
	}
	if len(p.Markdown) > EvidencePackBytes+64 {
		t.Fatalf("pack is %d bytes", len(p.Markdown))
	}
}

func TestSuppressedFindingsAreNotPublished(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("e"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	key := f.firstKey(a)
	if err := f.e.SetDecision("proj", a.Repo, key, "excluded_by_user"); err != nil {
		t.Fatal(err)
	}
	a2 := f.create(4)
	for i, p := range a2.Plan.Passes {
		if i < 2 {
			f.runPass(a2, p.PassID, PassDone, cand("e"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a2, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a2.AuditID)
	if _, err := f.e.Finalize("proj", a2.AuditID); err != nil {
		t.Fatal(err)
	}
	q, _ := f.e.PublishQueue("proj", a2.AuditID)
	if len(q.Items) != 0 {
		t.Fatalf("a finding the user excluded was queued: %+v", q.Items)
	}
}

func TestStopAndFail(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	if err := f.e.Stop("proj", a.AuditID, "user stopped"); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Stop("proj", a.AuditID, "again"); err != nil {
		t.Fatalf("a second stop must be harmless: %v", err)
	}
	if err := f.e.Fail("proj", a.AuditID, "x"); err == nil {
		t.Fatal("a stopped audit was marked failed")
	}
	if _, err := f.e.PassStart("proj", a.AuditID, "p02", ""); err == nil {
		t.Fatal("a pass started after the stop")
	}
	if _, err := f.e.PutCandidates("proj", a.AuditID, "p01", "", []Candidate{cand("b", "xss", "app/web.go", 4, "low")}); err == nil {
		t.Fatal("a stopped audit accepted candidates")
	}
	if _, err := f.e.Merge("proj", a.AuditID); err == nil {
		t.Fatal("a stopped audit was merged")
	}
	if _, err := f.e.Finalize("proj", a.AuditID); err == nil {
		t.Fatal("a stopped audit was finalized")
	}
	if rows, _, _ := f.e.ListVulns("proj", VulnFilter{}); len(rows) != 0 {
		t.Fatal("a stopped audit touched the baseline")
	}
	v, _ := f.e.GetAudit("proj", a.AuditID)
	if v.Audit.Stage != StageStopped || v.Audit.StopReason != "user stopped" || v.Audit.Counts.PassesDone != 1 {
		t.Fatalf("audit = %+v", v.Audit)
	}

	// a finished audit cannot be stopped; a verifying one can fail
	b := f.create(4)
	for i, p := range b.Plan.Passes {
		if i < 2 {
			f.runPass(b, p.PassID, PassDone, cand("c"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(b, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", b.AuditID)
	if err := f.e.Fail("proj", b.AuditID, "verification failed"); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Fail("proj", b.AuditID, "again"); err != nil {
		t.Fatal(err)
	}
	c := f.create(4)
	for _, p := range c.Plan.Passes {
		f.runPass(c, p.PassID, PassDone)
	}
	_, _ = f.e.Merge("proj", c.AuditID)
	if _, err := f.e.Finalize("proj", c.AuditID); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Stop("proj", c.AuditID, "late"); err == nil {
		t.Fatal("a finalized audit was stopped")
	}
}

func TestConcurrentWritesInOnePassLoseNothing(t *testing.T) {
	f := newFixture(t)
	a := f.create(2)
	p := a.Plan.Passes[0].PassID
	if _, err := f.e.PassStart("proj", a.AuditID, p, "t1"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			s, _ := store.Open(f.root) // as the separate tool-call handlers of one sidecar share state only on disk
			e := NewEngine(s, nil)
			for i := 0; i < 10; i++ {
				id := "c" + strings.Repeat("a", w) + "-" + strings.Repeat("b", i)
				res, err := e.PutCandidates("proj", a.AuditID, p, "t1", []Candidate{cand(id, "xss", "app/web.go", 4, "low")})
				if err != nil || len(res.Accepted) != 1 {
					t.Errorf("put %s: %+v %v", id, res, err)
				}
				if _, err := e.PutCoverage("proj", a.AuditID, p, "t1", []CoverageEntry{{Path: "app/w" + id, Status: "reviewed"}}); err != nil {
					t.Errorf("coverage: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	var cf CandidateFile
	if err := readJSON(filepath.Join(f.e.passDir("proj", a.AuditID, p), "candidates.json"), &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf.Candidates) != 80 {
		t.Fatalf("stored %d candidates, 80 were accepted", len(cf.Candidates))
	}
	var cov CoverageFile
	_ = readJSON(filepath.Join(f.e.passDir("proj", a.AuditID, p), "coverage.json"), &cov)
	if len(cov.Entries) != 80 {
		t.Fatalf("stored %d coverage entries, want 80", len(cov.Entries))
	}
}

func TestRootFilesDoNotCoverTheRepository(t *testing.T) {
	f := newFixture(t)
	write(t, filepath.Join(f.target, "package.json"), "{}\n")
	a := f.create(8)
	rootPass := ""
	for _, p := range a.Plan.Passes {
		for _, u := range p.Units {
			if p.Kind == "module" && u == RootUnit {
				rootPass = p.PassID
			}
			if u == "." && p.Kind == "module" {
				t.Fatalf("a module pass was given the whole repository: %+v", p)
			}
		}
	}
	if rootPass == "" {
		t.Fatalf("no module pass holds the root files: %+v", a.Plan.Passes)
	}
	// establish a baseline entry in app/db.go
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("x"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	// the line goes away, but only the root-files pass finishes next time
	write(t, filepath.Join(f.target, "app", "db.go"), "package app\n")
	b := f.create(8)
	var rootB string
	for _, p := range b.Plan.Passes {
		for _, u := range p.Units {
			if p.Kind == "module" && u == RootUnit {
				rootB = p.PassID
			}
		}
	}
	for _, p := range b.Plan.Passes {
		if p.PassID == rootB {
			f.runPass(b, p.PassID, PassDone)
		} else {
			if _, err := f.e.PassStart("proj", b.AuditID, p.PassID, ""); err != nil {
				t.Fatal(err)
			}
			// a model that claims everything: "." must not count
			_, _ = f.e.PutCoverage("proj", b.AuditID, p.PassID, "", []CoverageEntry{{Path: ".", Status: "reviewed"}})
			if err := f.e.PassAbort("proj", b.AuditID, p.PassID, "task failed"); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, _ = f.e.Merge("proj", b.AuditID)
	res, err := f.e.Finalize("proj", b.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Fixed != 0 || len(res.NotRedetected) != 0 {
		t.Fatalf("app/db.go was not covered by any finished pass: fixed=%v not_redetected=%v", res.Fixed, res.NotRedetected)
	}
	cov := f.e.buildCoverage("proj", b.AuditID, mustAudit(t, f, b))
	if cov.covers("app/db.go") || !cov.covers("package.json") || cov.covers("app/sub/x.go") {
		t.Fatalf("coverage paths = %v", cov.paths)
	}
}

func mustAudit(t *testing.T, f *fixture, a *Audit) *Audit {
	t.Helper()
	got, err := f.e.LoadAudit("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNewFindingNeverTakesAnExistingStableKey(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("o"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	r1, err := f.e.Finalize("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := r1.Items[0].StableKey
	// a copy of the same line appears above the old one; the old one is now the second occurrence
	query := "\trow := db.Query(\"SELECT * FROM users WHERE id = \" + id)\n"
	v2 := "package app\n\nimport \"database/sql\"\n\nfunc first(db *sql.DB, id string) {\n" + query + "\t_ = row\n}\n" +
		"// 1\n// 2\n// 3\n// 4\n// 5\n\nfunc find(db *sql.DB, id string) {\n" + query + "\t_ = row\n}\n"
	write(t, filepath.Join(f.target, "app", "db.go"), v2)
	b := f.create(4)
	for i, p := range b.Plan.Passes {
		if i < 2 {
			f.runPass(b, p.PassID, PassDone, cand("n"+p.PassID[1:], "injection", "app/db.go", 6, "high"), cand("m"+p.PassID[1:], "injection", "app/db.go", 17, "critical"))
		} else {
			f.runPass(b, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", b.AuditID)
	r2, err := f.e.Finalize("proj", b.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Items) != 2 || r2.Items[0].StableKey == r2.Items[1].StableKey {
		t.Fatalf("two findings share a stable key: %+v", r2.Items)
	}
	status := map[string]int{}
	for _, it := range r2.Items {
		status[it.BaselineStatus]++
	}
	if status[BaselineNew] != 1 || status[BaselineStillPresent] != 1 {
		t.Fatalf("statuses = %v", status)
	}
	rows, total, _ := f.e.ListVulns("proj", VulnFilter{})
	if total != 2 {
		t.Fatalf("the baseline lost a finding: %+v", rows)
	}
	q, _ := f.e.PublishQueue("proj", b.AuditID)
	if len(q.Items) != 2 || q.Items[0].Payload.Fingerprint == q.Items[1].Payload.Fingerprint {
		t.Fatalf("queue = %+v", q.Items)
	}
	found := false
	for _, r := range rows {
		found = found || r.StableKey == oldKey
	}
	if !found {
		t.Fatal("the old finding lost its stable key")
	}
}

func TestHitsNeverExceedPasses(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	for _, p := range []string{"p02", "p03"} {
		if _, err := f.e.PassStart("proj", a.AuditID, p, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := f.e.PutCandidates("proj", a.AuditID, p, "", []Candidate{cand("a", "injection", "app/db.go", 6, "high")}); err != nil {
			t.Fatal(err)
		}
		_ = f.e.PassAbort("proj", a.AuditID, p, "task failed")
	}
	if _, err := f.e.Merge("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	mf, _ := f.e.LoadMerged("proj", a.AuditID)
	if m := mf.Items[0]; m.Hits > m.Passes || m.Hits != 3 || m.Passes != 3 {
		t.Fatalf("hits %d of %d", m.Hits, m.Passes)
	}
}

func TestRepoNamesAreChecked(t *testing.T) {
	f := newFixture(t)
	if _, err := f.e.Create(CreateInput{Project: "proj", Target: f.target, Repo: "../../../escape"}); err == nil {
		t.Fatal("a repo name with .. was accepted")
	}
	if err := f.e.SetDecision("proj", "../../x", "m-0000000000000000", ""); err == nil {
		t.Fatal("SetDecision accepted a path as repo")
	}
}

func TestMergeBeforeAnyPassKeepsAuditUsable(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	if _, err := f.e.Merge("proj", a.AuditID); err == nil {
		t.Fatal("merge with no started pass should fail")
	}
	got, err := f.e.LoadAudit("proj", a.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Stage == StageMerging {
		t.Fatalf("stage stuck at %s", got.Stage)
	}
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
}

func TestExactAnchorBeatsFuzzyMatchOfAnOpenEntry(t *testing.T) {
	b := &Baseline{Entries: map[string]*BaselineEntry{
		"fixed-exact": {StableKey: "fixed-exact", File: "a.go", VulnClass: "injection", Anchor: "x", Line: 50, Status: "fixed"},
		"open-near":   {StableKey: "open-near", File: "a.go", VulnClass: "injection", Anchor: "y", Line: 52, Status: "open"},
	}}
	m := &Merged{File: "a.go", VulnClass: "injection", Anchor: "x", Line: 51}
	if got := b.match(m, map[string]bool{}, false); got == nil || got.StableKey != "fixed-exact" {
		t.Fatalf("matched %+v, want the exact anchor", got)
	}
}

func TestSkippedDescendantsAndPartialPassesDoNotCover(t *testing.T) {
	skipped := map[string]bool{"app/db.go": true}
	if !anySkippedWithin(skipped, "app") || !anySkippedWithin(skipped, "app/*") {
		t.Fatal("a skipped file inside the unit must stop the whole unit from counting")
	}
	if anySkippedWithin(skipped, "web") || anySkippedWithin(skipped, "./*") {
		t.Fatal("a skipped file elsewhere must not matter")
	}
	if !anySkippedWithin(map[string]bool{"app": true}, "app/api") {
		t.Fatal("a skipped directory holding the unit must count")
	}
}

func TestDiffRelationLooksAtEveryClusterMember(t *testing.T) {
	scope := Scope{Mode: "diff", ChangedFiles: []string{"app/handler.go"}}
	mk := func(pass string, conf float64, steps []Step) memberRef {
		c := Candidate{LocalID: pass, File: "lib/util.go", Line: 3, Anchor: "z", VulnClass: "injection", Trace: steps}
		c.Confidence = "low"
		if conf > 0 {
			c.Confidence = "high"
		}
		return memberRef{passID: pass, c: c}
	}
	cl := []memberRef{
		mk("p01", 0, []Step{{File: "app/handler.go", Line: 9}}),
		mk("p02", 1, []Step{{File: "lib/util.go", Line: 3}}),
	}
	if m := buildMerged("r", cl, 4, 4, scope); !m.DiffRelated {
		t.Fatal("a member that traces through a changed file makes the finding diff related")
	}
}

func TestOnlyOneOwnerClaimsAShard(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	f.runPass(a, "p02", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	if _, err := f.e.Merge("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.e.VerifyNext("proj", a.AuditID, "s01", fmt.Sprintf("owner-%d", i)); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d owners claimed the shard, want 1", ok)
	}
}

func TestEvidencePackBudgetCoversTheWholePack(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	big := cand("a", "injection", "app/db.go", 6, "high")
	for i := 0; i < 12; i++ {
		big.Trace = append(big.Trace, Step{Kind: "propagation", File: "app/db.go", Line: 6, Description: strings.Repeat("x", 900)})
	}
	f.runPass(a, "p01", PassDone, big)
	f.runPass(a, "p02", PassDone, big)
	_, _ = f.e.Merge("proj", a.AuditID)
	key := f.firstKey(a)
	f.verify(a, key, "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	p, err := f.e.EvidencePack("proj", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if len(raw) > EvidencePackBytes+256 {
		t.Fatalf("pack is %d bytes serialized", len(raw))
	}
}

func TestFinalizeClaimsTheAudit(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	_, _ = f.e.Merge("proj", a.AuditID)
	f.verify(a, f.firstKey(a), "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Stop("proj", a.AuditID, "late"); err == nil {
		t.Fatal("a finalized audit was stopped")
	}
}

func TestUnchangedFindingIsOnlyTouchedAndLinesStayConsistent(t *testing.T) {
	f := newFixture(t)
	run := func() *Audit {
		a := f.create(4)
		for i, p := range a.Plan.Passes {
			if i < 2 {
				f.runPass(a, p.PassID, PassDone, cand("same", "injection", "app/db.go", 6, "high"))
			} else {
				f.runPass(a, p.PassID, PassDone)
			}
		}
		if _, err := f.e.Merge("proj", a.AuditID); err != nil {
			t.Fatal(err)
		}
		f.verify(a, f.firstKey(a), "confirmed", true)
		if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
			t.Fatal(err)
		}
		return a
	}
	run()
	a2 := run()
	q, err := f.e.PublishQueue("proj", a2.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Items) != 1 || q.Items[0].Op != OpTouch {
		t.Fatalf("an unchanged finding must only be touched: %+v", q.Items)
	}
	mf, _ := f.e.LoadMerged("proj", a2.AuditID)
	for _, m := range mf.Items {
		if m.LineEnd < m.Line {
			t.Fatalf("range %d-%d", m.Line, m.LineEnd)
		}
	}
}

func TestExactMatchClaimsBeforeNearbyFinding(t *testing.T) {
	b := &Baseline{Entries: map[string]*BaselineEntry{
		"old": {StableKey: "old", File: "a.go", VulnClass: "injection", Anchor: "x", Line: 20, Status: "open"},
	}}
	claimed := map[string]bool{}
	near := &Merged{File: "a.go", VulnClass: "injection", Anchor: "y", Line: 12}
	exact := &Merged{File: "a.go", VulnClass: "injection", Anchor: "x", Line: 20}
	if b.match(near, claimed, true) != nil {
		t.Fatal("the exact-only pass must not match a fuzzy neighbour")
	}
	if en := b.match(exact, claimed, true); en == nil || en.StableKey != "old" {
		t.Fatalf("exact match = %+v", en)
	}
}

func TestSuppressedFindingIsNotMarkedFixedWhenItDisappears(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	for i, p := range a.Plan.Passes {
		if i < 2 {
			f.runPass(a, p.PassID, PassDone, cand("x"+p.PassID[1:], "injection", "app/db.go", 6, "high"))
		} else {
			f.runPass(a, p.PassID, PassDone)
		}
	}
	_, _ = f.e.Merge("proj", a.AuditID)
	key := f.firstKey(a)
	f.verify(a, key, "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	if err := f.e.SetDecision("proj", a.Repo, key, "excluded_by_user"); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(f.target, "app", "db.go"))
	a2 := f.create(4)
	for _, p := range a2.Plan.Passes {
		f.runPass(a2, p.PassID, PassDone)
	}
	_, _ = f.e.Merge("proj", a2.AuditID)
	res, err := f.e.Finalize("proj", a2.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Fixed) != 1 || !res.Fixed[0].Suppressed {
		t.Fatalf("fixed = %+v", res.Fixed)
	}
	q, _ := f.e.PublishQueue("proj", a2.AuditID)
	for _, it := range q.Items {
		if it.Op == OpMarkFixed {
			t.Fatalf("a user-excluded finding must not be published: %+v", it)
		}
	}
}

func TestIdsAreCheckedBeforeAnyLockFileIsCreated(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	outside := filepath.Join(f.target, "evil")
	for _, id := range []string{"../../../../../../../" + outside[1:], "p01/../../x", "../p01"} {
		if _, err := f.e.PutCandidates("proj", a.AuditID, id, "", nil); err == nil {
			t.Fatalf("pass id %q accepted", id)
		}
		if _, err := f.e.PutCoverage("proj", a.AuditID, id, "", nil); err == nil {
			t.Fatalf("pass id %q accepted", id)
		}
	}
	if _, err := f.e.PutCandidates("proj", "../x", "p01", "", nil); err == nil {
		t.Fatal("audit id accepted")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("something was created outside the store")
	}
	entries, _ := os.ReadDir(f.target)
	for _, en := range entries {
		if strings.Contains(en.Name(), "lock") {
			t.Fatalf("lock file %s in the audited source", en.Name())
		}
	}
}

func TestEvidencePackIsStaleWhenTheFileIsGone(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	f.runPass(a, "p02", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	_, _ = f.e.Merge("proj", a.AuditID)
	key := f.firstKey(a)
	f.verify(a, key, "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(f.target, "app", "db.go"))
	p, err := f.e.EvidencePack("proj", key)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Snapshot.Stale {
		t.Fatal("a deleted file must make the pack stale")
	}
}

func TestSymlinkedTargetCanBeAudited(t *testing.T) {
	f := newFixture(t)
	link := filepath.Join(t.TempDir(), "checkout")
	if err := os.Symlink(f.target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := BuildPlan(PlanInput{Target: link, Passes: 4}); err != nil {
		t.Fatalf("a symlinked target was refused: %v", err)
	}
}

func TestRepeatedFinalizeDoesNotPullACompleteAuditBack(t *testing.T) {
	f := newFixture(t)
	a := f.create(4)
	f.runPass(a, "p01", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	f.runPass(a, "p02", PassDone, cand("a", "injection", "app/db.go", 6, "high"))
	_, _ = f.e.Merge("proj", a.AuditID)
	key := f.firstKey(a)
	f.verify(a, key, "confirmed", true)
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	// the publisher acknowledges everything and the audit completes
	for {
		it, left, err := f.e.PublishNext("proj", a.AuditID)
		if err != nil {
			t.Fatal(err)
		}
		if it == nil {
			break
		}
		if _, err := f.e.PublishAck("proj", a.AuditID, it.StableKey, "fnd_1", "open"); err != nil {
			t.Fatal(err)
		}
		_ = left
	}
	if got, _ := f.e.LoadAudit("proj", a.AuditID); got.Stage != StageComplete {
		t.Fatalf("stage = %s", got.Stage)
	}
	if _, err := f.e.Finalize("proj", a.AuditID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.e.LoadAudit("proj", a.AuditID); got.Stage != StageComplete {
		t.Fatalf("a repeated Finalize moved the audit to %s", got.Stage)
	}
}

func TestRootUnitCoveragePathIsKept(t *testing.T) {
	f := newFixture(t)
	write(t, filepath.Join(f.target, "package.json"), "{}\n")
	a := f.create(8)
	var root string
	for _, p := range a.Plan.Passes {
		for _, u := range p.Units {
			if u == RootUnit && p.Kind == "module" {
				root = p.PassID
			}
		}
	}
	if root == "" {
		t.Fatal("plan has no root module unit")
	}
	if _, err := f.e.PassStart("proj", a.AuditID, root, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.PutCoverage("proj", a.AuditID, root, "", []CoverageEntry{{Path: "./*", Status: "reviewed"}}); err != nil {
		t.Fatal(err)
	}
	var cf CoverageFile
	if err := readJSON(filepath.Join(f.e.passDir("proj", a.AuditID, root), "coverage.json"), &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf.Entries) != 1 || cf.Entries[0].Path != RootUnit {
		t.Fatalf("coverage = %+v", cf.Entries)
	}
	if !pathWithinUnits(cf.Entries[0].Path, []string{RootUnit}) || !unitContains(cf.Entries[0].Path, "package.json") {
		t.Fatal("the root unit must cover root files")
	}
}
