package tools

import "github.com/xsec-labs/xsec-plugin-code-audit/sidecar/internal/codeaudit/source"

type (
	sourceReader = source.Reader
	sourceFile   = source.File
	// Snippet is source text frozen at the moment a finding was stored.
	Snippet = source.Snippet
)

func newSourceReader(target string) (*sourceReader, error) { return source.New(target) }
