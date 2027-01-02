package validate

import (
	"os"
	"path/filepath"
	"testing"
)

// The golden corpus runs without a ledger directory, so the checks against real files are covered here.
func TestArtifactFileProblem(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "agents", "a1", "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "agents", "a1", "artifacts", "out.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"agents/a1/artifacts/out.txt":    "",
		"agents/a1/artifacts/none.txt":   `artifact file "agents/a1/artifacts/none.txt" does not exist in the ledger directory`,
		"agents/a1/artifacts":            `artifact file "agents/a1/artifacts" must be a regular file`,
		"agents/a1/artifacts/out.txt/in": `artifact file "agents/a1/artifacts/out.txt/in" does not exist in the ledger directory`,
	}
	if err := os.Symlink("artifacts", filepath.Join(root, "agents", "a1", "link")); err == nil {
		cases["agents/a1/link/out.txt"] = `artifact file "agents/a1/link/out.txt" must not be or pass through a symlink`
	}
	for artifact, want := range cases {
		if got := artifactFileProblem(artifact, root); got != want {
			t.Errorf("%s: got %q, want %q", artifact, got, want)
		}
	}
}
