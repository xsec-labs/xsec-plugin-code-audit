package audit

// Class is a vulnerability class of the audit.
type Class struct {
	ID    string
	Label string // English label used in prompts
	Hint  string // what the hunter looks for
	// Langs are the languages where the class is relevant; empty means every language.
	Langs []string
}

// Classes lists the classes in priority order.
var Classes = []Class{
	{ID: "injection", Label: "injection", Hint: "SQL/NoSQL/OS command/template/LDAP injection: untrusted data reaching a query, shell, template or interpreter"},
	{ID: "authz", Label: "broken access control", Hint: "missing or bypassable authorization, IDOR, privilege escalation, tenant isolation"},
	{ID: "authn", Label: "authentication and session", Hint: "login, session, token/JWT validation, password reset, MFA bypass"},
	{ID: "ssrf", Label: "SSRF", Hint: "server-side requests to attacker-influenced URLs, redirects, webhooks, URL fetchers"},
	{ID: "xss", Label: "XSS and output encoding", Hint: "untrusted data rendered into HTML/JS/DOM without encoding", Langs: []string{"js", "php", "html", "java", "py", "rb", "cs", "go"}},
	{ID: "path", Label: "path traversal and file handling", Hint: "path traversal, unsafe upload, archive extraction (zip slip), arbitrary file read or write"},
	{ID: "deserialization", Label: "unsafe deserialization", Hint: "deserializing untrusted data into objects, unsafe YAML/pickle/Java serialization", Langs: []string{"java", "py", "php", "rb", "cs", "js"}},
	{ID: "secrets", Label: "secrets and cryptography", Hint: "hard-coded credentials, weak or misused cryptography, predictable tokens"},
	{ID: "logic", Label: "business logic and races", Hint: "broken invariants, state-machine bypass, race conditions, integer or price manipulation"},
	{ID: "memory", Label: "memory safety", Hint: "buffer overflows, use-after-free, integer overflow in native code, unsafe blocks", Langs: []string{"c", "rust"}},
	{ID: "config", Label: "dependencies and configuration", Hint: "dangerous defaults, exposed debug endpoints, CI/CD and deployment configuration, vulnerable dependencies"},
}

// ClassIDs is every class id plus "other".
func ClassIDs() []string {
	out := make([]string, 0, len(Classes)+1)
	for _, c := range Classes {
		out = append(out, c.ID)
	}
	return append(out, "other")
}

// ValidClass reports whether id is a known class id (or "other").
func ValidClass(id string) bool {
	for _, c := range ClassIDs() {
		if c == id {
			return true
		}
	}
	return false
}

func classByID(id string) Class {
	for _, c := range Classes {
		if c.ID == id {
			return c
		}
	}
	return Class{ID: id, Label: id, Hint: "anything that is a security weakness"}
}

// langOfExt maps a file extension to a coarse language key used by class relevance.
var langOfExt = map[string]string{
	".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".vue": "js", ".mjs": "js", ".cjs": "js", ".svelte": "js",
	".html": "html", ".htm": "html", ".erb": "rb", ".ejs": "html",
	".php": "php", ".py": "py", ".rb": "rb", ".java": "java", ".kt": "java", ".scala": "java", ".jsp": "java",
	".go": "go", ".cs": "cs", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cxx": "c", ".rs": "rust",
	".swift": "swift", ".m": "c", ".sh": "sh",
}
