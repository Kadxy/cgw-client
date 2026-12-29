package fileio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultLockTimeout      = 15 * time.Second
	defaultDeadPIDGrace     = 250 * time.Millisecond
	defaultFallbackStaleTTL = 8 * time.Second
	lockPollInterval        = 50 * time.Millisecond
)

// ErrLockTimeout reports that a file lock could not be acquired before the deadline.
var ErrLockTimeout = errors.New("fileio: lock timeout")

// LockOptions configures PID-guarded atomic file locking.
type LockOptions struct {
	Timeout          time.Duration
	DeadPIDGrace     time.Duration
	FallbackStaleTTL time.Duration
	IsProcessAlive   func(pid int) bool
}

// WithFileLock acquires an exclusive PID-tokenized lock file at lockPath, executes fn,
// and releases the lock only if it still owns the token.
func WithFileLock(
	ctx context.Context,
	lockPath string,
	opts LockOptions,
	fn func() error,
) error {
	if ctx == nil {
		ctx = context.TODO()
	}
	expanded := ExpandHome(lockPath)
	if expanded == "" {
		return errors.New("fileio: empty lock path")
	}
	if err := os.MkdirAll(filepath.Dir(expanded), 0o700); err != nil {
		return fmt.Errorf("fileio: mkdir lock dir: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultLockTimeout
	}
	deadPIDGrace := opts.DeadPIDGrace
	if deadPIDGrace <= 0 {
		deadPIDGrace = defaultDeadPIDGrace
	}
	fallbackTTL := opts.FallbackStaleTTL
	if fallbackTTL <= 0 {
		fallbackTTL = defaultFallbackStaleTTL
	}

	token, err := newLockToken()
	if err != nil {
		return err
	}

	deadline := time.Now().Add(timeout)
	for {
		acquired, acquireErr := tryAcquireLock(expanded, token)
		if acquireErr != nil {
			return acquireErr
		}
		if acquired {
			defer releaseLock(expanded, token)
			return fn()
		}

		if shouldReclaimLock(expanded, deadPIDGrace, fallbackTTL, opts.IsProcessAlive) {
			_ = os.Remove(expanded)
			continue
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %q", ErrLockTimeout, expanded)
		}

		timer := time.NewTimer(lockPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("fileio: wait lock %q: %w", expanded, ctx.Err())
		case <-timer.C:
		}
	}
}

func tryAcquireLock(lockPath, token string) (bool, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("fileio: open lock %q: %w", lockPath, err)
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(lockPath)
		return false, fmt.Errorf("fileio: write lock %q: %w", lockPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(lockPath)
		return false, fmt.Errorf("fileio: close lock %q: %w", lockPath, err)
	}
	return true, nil
}

func releaseLock(lockPath, token string) {
	cur, err := os.ReadFile(lockPath)
	if err != nil {
		return
	}
	if strings.TrimSpace(string(cur)) == token {
		_ = os.Remove(lockPath)
	}
}

func shouldReclaimLock(
	lockPath string,
	deadPIDGrace time.Duration,
	fallbackTTL time.Duration,
	isAlive func(int) bool,
) bool {
	info, err := os.Stat(lockPath)
	if err != nil {
		return false
	}
	age := time.Since(info.ModTime())
	if age <= deadPIDGrace {
		return false
	}

	ownerPID := readLockOwnerPID(lockPath)
	// Never reclaim a lock owned by a confirmed live PID; only reclaim dead PIDs
	// or unreadable/zero-byte lock files past fallbackTTL.
	if ownerPID > 0 && ownerPID != os.Getpid() && isAlive != nil && !isAlive(ownerPID) {
		return true
	}
	if ownerPID == 0 && age > fallbackTTL {
		return true
	}
	return false
}

func readLockOwnerPID(lockPath string) int {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return 0
	}
	text := strings.TrimSpace(string(raw))
	if idx := strings.IndexByte(text, ':'); idx > 0 {
		text = text[:idx]
	}
	pid, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func newLockToken() (string, error) {
	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("fileio: generate lock token: %w", err)
	}
	return fmt.Sprintf(
		"%d:%d:%s",
		os.Getpid(),
		time.Now().UnixNano(),
		hex.EncodeToString(randBytes[:]),
	), nil
}
