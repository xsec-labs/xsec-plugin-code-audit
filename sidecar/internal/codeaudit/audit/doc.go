// Package audit is the background batch mode of the code-audit plugin (v2): one audit is many read-only agent
// passes over one source tree, merged by fingerprint, verified independently, and tracked against a per-project
// baseline (new / still present / fixed).
//
// The package has no MCP dependency. The host's batch scheduler calls BuildPlan, Create, Merge, Finalize and the publish
// functions in process; the MCP tools in package tools are thin wrappers over the pass, verify and read functions
// for the background agents and for foreground sessions. Every file has one writer; shared files (audit.json, the
// baseline, the publish queue) are only changed under a cross-process file lock. See the interface document in the
// project files (code-audit/v2-backend).
package audit
