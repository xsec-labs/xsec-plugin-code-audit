package store

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// TestMain lets the test binary act as the worker of TestLockAcrossProcesses.
func TestMain(m *testing.M) {
	if dir := os.Getenv("CODEAUDIT_LOCK_WORKER"); dir != "" {
		s, err := Open(dir)
		if err != nil {
			os.Exit(2)
		}
		counter := filepath.Join(dir, "counter")
		for i := 0; i < 50; i++ {
			s.Lock()
			raw, _ := os.ReadFile(counter)
			n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
			_ = os.WriteFile(counter, []byte(strconv.Itoa(n+1)), 0o600)
			s.Unlock()
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestLockAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	const workers = 6
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), "CODEAUDIT_LOCK_WORKER="+dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("worker: %v: %s", err, out)
			}
		}()
	}
	wg.Wait()
	raw, err := os.ReadFile(filepath.Join(dir, "counter"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(raw)); got != strconv.Itoa(workers*50) {
		t.Fatalf("counter = %s, want %d (a lost update means the lock did not exclude)", got, workers*50)
	}
}

func TestWithFileLockTimesOutWhenHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	l, err := AcquireFileLock(path+".lock", LockTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if _, err := AcquireFileLock(path+".lock", 50_000_000); err == nil {
		t.Fatal("second acquisition of a held lock succeeded")
	}
}

func TestNextRunSkipsTakenNumbers(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.NextRun("p", "r")
	b, _ := s.NextRun("p", "r")
	if a.N == b.N {
		t.Fatalf("same number twice: %d", a.N)
	}
}
