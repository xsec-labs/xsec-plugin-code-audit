package store

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// LockTimeout is how long a caller waits for a file lock. The host cuts a plugin call at 20 seconds, so waiting
// longer would only turn a busy lock into a lost call.
const LockTimeout = 10 * time.Second

const lockPoll = 10 * time.Millisecond

// FileLock is an exclusive advisory lock on a lock file, shared by every process that uses the data directory.
type FileLock struct{ f *os.File }

// AcquireFileLock takes the exclusive lock on path (creating the file) or fails after timeout.
func AcquireFileLock(path string, timeout time.Duration) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err := tryLockFile(f)
		if err == nil {
			return &FileLock{f: f}, nil
		}
		if !isLockContended(err) {
			_ = f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("another process holds %s (waited %s)", filepath.Base(path), timeout)
		}
		time.Sleep(lockPoll)
	}
}

// Release drops the lock; closing the file also releases it if the process dies first.
func (l *FileLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	unlockFile(l.f)
	_ = l.f.Close()
	l.f = nil
}

// WithFileLock runs fn while holding the lock on path+".lock".
func WithFileLock(path string, fn func() error) error {
	l, err := AcquireFileLock(path+".lock", LockTimeout)
	if err != nil {
		return err
	}
	defer l.Release()
	return fn()
}
