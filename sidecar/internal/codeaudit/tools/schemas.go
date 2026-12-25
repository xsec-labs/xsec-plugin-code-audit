package tools

// JSON Schemas of the tool arguments. Handlers re-check every field (strictKeys, types, ranges), so a schema
// is guidance for the model and the host UI, not the only line of defence.

const schemaRunOnly = `{"type":"object","properties":{"run_id":{"type":"string","description":"<repo>/run-<N>"}},"required":["run_id"],"additionalProperties":false}`

const schemaRunStart = `{"type":"object","properties":{
"target":{"type":"string","description":"Absolute path of the source tree to audit. Only read, never executed."},
"profile":{"type":"string","enum":["quick","standard","deep"]},
"scope":{"type":"object","properties":{"mode":{"type":"string","enum":["repo","paths","diff"]},"paths":{"type":"array","items":{"type":"string"}},"base":{"type":"string"},"head":{"type":"string"}},"additionalProperties":false},
"budget":{"type":"integer","minimum":1,"maximum":100000,"description":"Maximum sub-agent invocations for the run."},
"focus":{"type":"array","items":{"type":"string"},"description":"Free-text areas the user wants emphasised."},
"source_ref":{"type":"object","properties":{"commit":{"type":"string"},"dirty":{"type":"boolean"}},"additionalProperties":false},
"repo":{"type":"string","description":"Override the repository name used to group runs."},
"companions":{"type":"array","items":{"type":"string"},"description":"Selected companion file names of the skill."}
},"required":["target"],"additionalProperties":false}`

const schemaRunUpdate = `{"type":"object","properties":{
"run_id":{"type":"string"},
"phase":{"type":"string","enum":["recon","hunt","validate","output","verify","report"]},
"status":{"type":"string","enum":["in_progress","incomplete"]},
"incomplete_reason":{"type":"string"},
"budget":{"type":"integer","minimum":1,"maximum":100000},
"note":{"type":"string"}
},"required":["run_id"],"additionalProperties":false}`

const schemaArchitecturePut = `{"type":"object","properties":{"run_id":{"type":"string"},"markdown":{"type":"string"}},"required":["run_id","markdown"],"additionalProperties":false}`

const schemaAgentNote = `{"type":"object","properties":{
"run_id":{"type":"string"},
"event":{"type":"string","enum":["dispatched","returned","failed"]},
"agent_id":{"type":"string","description":"Canonical lowercase id, unique per delegation."},
"role":{"type":"string","enum":["recon","hunter","critic","verifier","record_verifier"]},
"phase":{"type":"string","enum":["recon","hunt","validate","output","verify","report"]},
"unit_ids":{"type":"array","items":{"type":"string"}},
"summary":{"type":"string"}
},"required":["run_id","event","agent_id","role"],"additionalProperties":false}`

const schemaRunsList = `{"type":"object","properties":{"repo":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}`

const schemaRunGet = `{"type":"object","properties":{"run_id":{"type":"string"},"include_architecture":{"type":"boolean"},"include_agents":{"type":"boolean"}},"required":["run_id"],"additionalProperties":false}`

const schemaLedgerPut = `{"type":"object","properties":{
"run_id":{"type":"string"},
"units":{"type":"array","items":{"type":"object"},"description":"Coverage units exactly as the skill's coverage-ledger format defines them. coverage_id may be omitted: it is derived from canonical_refs."},
"mode":{"type":"string","enum":["upsert","replace"],"description":"upsert (default) merges units by coverage_id into the stored ledger; replace stores exactly the given units."},
"remove":{"type":"array","items":{"type":"string"},"description":"coverage_ids to drop (upsert mode)."}
},"required":["run_id"],"additionalProperties":false}`

const schemaCoverageGet = `{"type":"object","properties":{
"run_id":{"type":"string"},
"status":{"type":"string","enum":["planned","not_applicable","out_of_scope","in_progress","covered","candidate","blocked","deferred"]},
"coverage_id":{"type":"string","description":"Return only this unit."},
"summary_only":{"type":"boolean"},
"limit":{"type":"integer","minimum":1,"maximum":1000},
"offset":{"type":"integer","minimum":0,"maximum":100000}
},"required":["run_id"],"additionalProperties":false}`

const schemaFindingsPut = `{"type":"object","properties":{
"run_id":{"type":"string"},
"records":{"type":"array","items":{"type":"object"},"description":"Finding records of the confirmed, needs_validation or rejected branches of report-schema.json. Every file/line is checked against the target source."},
"mode":{"type":"string","enum":["upsert","replace"],"description":"upsert (default) merges by fingerprint; replace stores exactly the given records."},
"remove":{"type":"array","items":{"type":"string"},"description":"Fingerprints to drop (upsert mode)."}
},"required":["run_id"],"additionalProperties":false}`

const schemaFindingsList = `{"type":"object","properties":{
"run_id":{"type":"string"},
"verdict":{"type":"string","enum":["confirmed","needs_validation","rejected"]},
"severity":{"type":"string","enum":["informational","low","medium","high","critical"]},
"query":{"type":"string","description":"Substring of title, description or a file path."},
"limit":{"type":"integer","minimum":1,"maximum":500},
"offset":{"type":"integer","minimum":0,"maximum":100000}
},"required":["run_id"],"additionalProperties":false}`

const schemaFindingGet = `{"type":"object","properties":{"run_id":{"type":"string"},"fingerprint":{"type":"string"}},"required":["run_id","fingerprint"],"additionalProperties":false}`

const schemaFindingState = `{"type":"object","properties":{
"run_id":{"type":"string"},
"fingerprint":{"type":"string"},
"fix_status":{"type":"string","enum":["proposed","fixed","still_present","cannot_determine","none"],"description":"none clears it."},
"fix_note":{"type":"string"},
"user_decision":{"type":"string","enum":["confirmed_by_user","excluded_by_user","none"],"description":"none clears it."},
"user_note":{"type":"string"},
"vuln_id":{"type":"string","description":"Id of the project vulnerability this finding was linked to; empty string unlinks."}
},"required":["run_id","fingerprint"],"additionalProperties":false}`

const schemaReportBuild = `{"type":"object","properties":{
"run_id":{"type":"string"},
"language":{"type":"string","enum":["zh","en"],"description":"Language of the generated headings (default zh)."},
"summary":{"type":"string","description":"Optional executive summary (Markdown) placed at the top of REPORT.md."}
},"required":["run_id"],"additionalProperties":false}`

const schemaExport = `{"type":"object","properties":{
"run_id":{"type":"string"},
"format":{"type":"string","enum":["sarif","csv","markdown","json"]},
"include_needs_validation":{"type":"boolean"}
},"required":["run_id","format"],"additionalProperties":false}`

const schemaReportRead = `{"type":"object","properties":{"run_id":{"type":"string"},"name":{"type":"string","enum":["REPORT.md","FINDINGS-DETAIL.md","NEEDS-VALIDATION.md","architecture.md"]}},"required":["run_id","name"],"additionalProperties":false}`

// ---- v2: background batch audits ----

const schemaPassStart = `{"type":"object","properties":{"audit_id":{"type":"string","description":"aud-YYYYMMDD-xxxx from your instructions"},"pass_id":{"type":"string","description":"p01..p32"}},"required":["audit_id","pass_id"],"additionalProperties":false}`

const stepProps = `"file":{"type":"string","description":"repository-relative path"},"line":{"type":"integer","minimum":1},"description":{"type":"string"}`

const schemaCandidatePut = `{"type":"object","properties":{"audit_id":{"type":"string"},"pass_id":{"type":"string"},
"candidates":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","properties":{
"local_id":{"type":"string","description":"^[a-z0-9][a-z0-9-]{0,39}$, unique in your pass"},
"vuln_class":{"type":"string","enum":["injection","authz","authn","ssrf","xss","path","deserialization","secrets","logic","memory","config","other"]},
"title":{"type":"string"},"description":{"type":"string"},
"file":{"type":"string","description":"repository-relative path of the line that triggers the vulnerability"},"line":{"type":"integer","minimum":1},"line_end":{"type":"integer","minimum":1},"symbol":{"type":"string"},
"severity":{"type":"string","enum":["informational","low","medium","high","critical"]},"confidence":{"type":"string","enum":["low","medium","high"]},
"trace":{"type":"array","maxItems":12,"items":{"type":"object","properties":{"kind":{"type":"string","enum":["entrypoint","propagation","sink"]},` + stepProps + `},"required":["kind","file","line"],"additionalProperties":false}},
"evidence":{"type":"array","maxItems":6,"items":{"type":"object","properties":{` + stepProps + `},"required":["file","line"],"additionalProperties":false}},
"root_cause":{"type":"string"},"conditions":{"type":"string"},"remediation":{"type":"string"},"cwe":{"type":"array","maxItems":5,"items":{"type":"string","pattern":"^CWE-[0-9]{1,5}$"}}
},"required":["local_id","vuln_class","title","description","file","line","severity","confidence"],"additionalProperties":false}}
},"required":["audit_id","pass_id","candidates"],"additionalProperties":false}`

const schemaCoveragePut = `{"type":"object","properties":{"audit_id":{"type":"string"},"pass_id":{"type":"string"},
"entries":{"type":"array","minItems":1,"maxItems":500,"items":{"type":"object","properties":{"path":{"type":"string","description":"file or directory, repository-relative; \".\" for everything"},"status":{"type":"string","enum":["reviewed","partial","skipped"]},"note":{"type":"string"}},"required":["path","status"],"additionalProperties":false}}
},"required":["audit_id","pass_id","entries"],"additionalProperties":false}`

const schemaPassFinish = `{"type":"object","properties":{"audit_id":{"type":"string"},"pass_id":{"type":"string"},"status":{"type":"string","enum":["done","partial","failed"]},"summary":{"type":"string"}},"required":["audit_id","pass_id","status"],"additionalProperties":false}`

const schemaVerifyNext = `{"type":"object","properties":{"audit_id":{"type":"string"},"shard_id":{"type":"string","description":"s01.."}},"required":["audit_id","shard_id"],"additionalProperties":false}`

const schemaVerifyPut = `{"type":"object","properties":{"audit_id":{"type":"string"},"shard_id":{"type":"string"},"merge_key":{"type":"string"},
"verdict":{"type":"string","enum":["confirmed","rejected","inconclusive"]},"reason":{"type":"string","description":"at least 20 bytes: what you checked"},
"reachability":{"type":"string","enum":["reachable","conditional","unreachable","unknown"]},
"evidence":{"type":"array","maxItems":6,"items":{"type":"object","properties":{` + stepProps + `},"required":["file","line"],"additionalProperties":false}},
"counter_evidence":{"type":"array","maxItems":6,"items":{"type":"object","properties":{` + stepProps + `},"required":["file","line"],"additionalProperties":false}},
"severity":{"type":"object","properties":{"overall":{"type":"string","enum":["informational","low","medium","high","critical"]},"reason":{"type":"string"}},"required":["overall","reason"],"additionalProperties":false},
"refined":{"type":"object","properties":{"title":{"type":"string"},"description":{"type":"string"},"remediation":{"type":"string"},"trace":{"type":"array","maxItems":12,"items":{"type":"object","properties":{"kind":{"type":"string","enum":["entrypoint","propagation","sink"]},` + stepProps + `},"required":["kind","file","line"],"additionalProperties":false}}},"additionalProperties":false}
},"required":["audit_id","shard_id","merge_key","verdict","reason"],"additionalProperties":false}`

const schemaVerifyFinish = `{"type":"object","properties":{"audit_id":{"type":"string"},"shard_id":{"type":"string"},"summary":{"type":"string"}},"required":["audit_id","shard_id"],"additionalProperties":false}`

const schemaPeek = `{"type":"object","properties":{"audit_id":{"type":"string"},"file":{"type":"string"},"line":{"type":"integer","minimum":1},"radius":{"type":"integer","minimum":1,"maximum":40}},"required":["audit_id","file","line"],"additionalProperties":false}`

const schemaAuditList = `{"type":"object","properties":{"repo":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}`

const schemaAuditGet = `{"type":"object","properties":{"audit_id":{"type":"string"}},"required":["audit_id"],"additionalProperties":false}`

const schemaVulnList = `{"type":"object","properties":{"repo":{"type":"string"},"baseline":{"type":"string","enum":["new","still_present","fixed","all"]},"severity":{"type":"string","enum":["informational","low","medium","high","critical"]},"query":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500},"offset":{"type":"integer","minimum":0}},"additionalProperties":false}`

const schemaStableKey = `{"type":"object","properties":{"stable_key":{"type":"string","description":"m-… as listed by code_audit_vuln_list"}},"required":["stable_key"],"additionalProperties":false}`

const schemaPublishNext = `{"type":"object","properties":{"audit_id":{"type":"string"}},"required":["audit_id"],"additionalProperties":false}`

const schemaPublishAck = `{"type":"object","properties":{"audit_id":{"type":"string"},"stable_key":{"type":"string"},"finding_id":{"type":"string"},"status":{"type":"string"}},"required":["audit_id","stable_key"],"additionalProperties":false}`
