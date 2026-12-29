// Package fileio centralizes symlink-safe atomic file I/O, byte-preserving
// JSON object patching, and PID-guarded file locking for ~/.cgw and ~/.claude.
package fileio

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	renameAttempts = 5
	renameBackoff  = 30 * time.Millisecond
)

// ExpandHome replaces a leading "~", "~/", or "~\" with the current user's home directory.
func ExpandHome(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return ""
	}
	if trimmed == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return trimmed
	}
	if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

// ResolveWriteTarget resolves a symlink destination so atomic renames update
// the linked target file rather than replacing the symlink itself.
func ResolveWriteTarget(path string) string {
	expanded := ExpandHome(path)
	info, err := os.Lstat(expanded)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return expanded
	}
	resolved, err := filepath.EvalSymlinks(expanded)
	if err != nil || resolved == "" {
		return expanded
	}
	return resolved
}

// WriteBytesAtomic writes data to a 0600 temporary sibling file, fsyncs it,
// applies perm, and atomically renames it onto path (following symlinks).
func WriteBytesAtomic(path string, data []byte, perm os.FileMode) error {
	target := ResolveWriteTarget(path)
	if target == "" {
		return errors.New("fileio: empty target path")
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("fileio: mkdir %q: %w", dir, err)
	}

	tmpPath, err := uniqueTempPath(target)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("fileio: create temp %q: %w", tmpPath, err)
	}

	if err := writeAndSyncFile(f, data); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fileio: write temp %q: %w", tmpPath, err)
	}

	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fileio: chmod temp %q: %w", tmpPath, err)
	}

	if err := renameWithRetry(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fileio: rename %q: %w", target, err)
	}
	return nil
}

// WriteJSONAtomic marshals v as indented JSON with a trailing newline and writes it atomically.
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("fileio: marshal json for %q: %w", path, err)
	}
	data = append(data, '\n')
	return WriteBytesAtomic(path, data, perm)
}

func uniqueTempPath(target string) (string, error) {
	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("fileio: generate temp suffix: %w", err)
	}
	return fmt.Sprintf(
		"%s.tmp.%d.%s",
		target,
		os.Getpid(),
		hex.EncodeToString(randBytes[:]),
	), nil
}

func writeAndSyncFile(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func renameWithRetry(src, dst string) error {
	var lastErr error
	for attempt := range renameAttempts {
		lastErr = os.Rename(src, dst)
		if lastErr == nil {
			return nil
		}
		if attempt < renameAttempts-1 {
			time.Sleep(renameBackoff * time.Duration(attempt+1))
		}
	}
	return lastErr
}
