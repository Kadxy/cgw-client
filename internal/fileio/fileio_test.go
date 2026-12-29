package fileio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpandHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("resolve user home: %v", err)
	}

	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "empty", input: "   ", expected: ""},
		{name: "tilde only", input: "~", expected: home},
		{name: "tilde slash subpath", input: "~/.cgw/profiles", expected: filepath.Join(home, ".cgw/profiles")},
		{name: "tilde backslash subpath", input: `~\.cgw`, expected: filepath.Join(home, ".cgw")},
		{name: "absolute path unchanged", input: "/tmp/example", expected: "/tmp/example"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExpandHome(tc.input); got != tc.expected {
				t.Fatalf("ExpandHome(%q) = %q, expected %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestWriteBytesAtomic_SymlinkAndPerm(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real", "target.txt")
	if err := WriteBytesAtomic(realFile, []byte("initial"), 0o600); err != nil {
		t.Fatalf("initial write: %v", err)
	}

	linkPath := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := WriteBytesAtomic(linkPath, []byte("updated"), 0o644); err != nil {
		t.Fatalf("atomic write through symlink: %v", err)
	}

	// Symlink must still be a symlink pointing to realFile.
	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %q to remain a symlink", linkPath)
	}

	got, err := os.ReadFile(realFile)
	if err != nil {
		t.Fatalf("read real target: %v", err)
	}
	if string(got) != "updated" {
		t.Fatalf("real target content = %q, expected %q", string(got), "updated")
	}

	if runtime.GOOS != "windows" {
		st, err := os.Stat(realFile)
		if err != nil {
			t.Fatalf("stat real target: %v", err)
		}
		if st.Mode().Perm() != 0o644 {
			t.Fatalf("real target perm = %o, expected 0644", st.Mode().Perm())
		}
	}

	// Ensure no leftover .tmp files exist.
	entries, err := os.ReadDir(filepath.Dir(realFile))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "target.txt" {
		t.Fatalf("unexpected directory entries after atomic write: %v", entries)
	}
}

func TestJSONObject_SurgicalMergePreservesUnknownFieldsByteForByte(t *testing.T) {
	type mcpEntry struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}

	tmp := t.TempDir()
	path := filepath.Join(tmp, "settings.json")

	// Missing file returns empty object with exists=false.
	obj, exists, err := ReadJSONObject(path)
	if err != nil || exists || len(obj) != 0 {
		t.Fatalf("missing file read = (%v, %v, %v), expected empty/false/nil", obj, exists, err)
	}

	// Write a document with custom nested structure, precise large integer, and scalar env types.
	origRaw := `{
  "customBigInt": 9007199254740993,
  "mcpServer": {"command":"npx","args":["-y","server"]},
  "env": {
    "KEEP_USER": "hello",
    "BOOL_FLAG": true,
    "NUM_FLAG": 42
  }
}`
	if err := os.WriteFile(path, []byte(origRaw), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	obj, exists, err = ReadJSONObjectWithRetry(path, 2, 10*time.Millisecond)
	if err != nil || !exists {
		t.Fatalf("read fixture: exists=%v err=%v", exists, err)
	}

	rawBigIntBefore, ok := obj.Raw("customBigInt")
	if !ok || string(rawBigIntBefore) != "9007199254740993" {
		t.Fatalf("unexpected customBigInt raw = %q (ok=%v)", string(rawBigIntBefore), ok)
	}

	mcp, hasMCP, err := UnmarshalField[mcpEntry](obj, "mcpServer")
	if err != nil || !hasMCP || mcp.Command != "npx" || len(mcp.Args) != 2 {
		t.Fatalf("UnmarshalField mcpServer = (%+v, %v, %v)", mcp, hasMCP, err)
	}

	envObj, hasEnv, err := obj.Object("env")
	if err != nil || !hasEnv {
		t.Fatalf("read nested env object: hasEnv=%v err=%v", hasEnv, err)
	}
	if v, ok := envObj.ScalarString("BOOL_FLAG"); !ok || v != "true" {
		t.Fatalf("ScalarString BOOL_FLAG = (%q, %v)", v, ok)
	}
	if v, ok := envObj.ScalarString("NUM_FLAG"); !ok || v != "42" {
		t.Fatalf("ScalarString NUM_FLAG = (%q, %v)", v, ok)
	}

	if err := envObj.Set("NEW_VAR", "value"); err != nil {
		t.Fatalf("set NEW_VAR: %v", err)
	}
	if err := obj.SetObject("env", envObj); err != nil {
		t.Fatalf("set env object: %v", err)
	}
	if err := WriteJSONAtomic(path, obj, 0o600); err != nil {
		t.Fatalf("write merged json: %v", err)
	}

	reloaded, exists, err := ReadJSONObject(path)
	if err != nil || !exists {
		t.Fatalf("reload merged json: exists=%v err=%v", exists, err)
	}
	rawBigIntAfter, _ := reloaded.Raw("customBigInt")
	if !bytes.Equal(bytes.TrimSpace(rawBigIntAfter), []byte("9007199254740993")) {
		t.Fatalf("64-bit integer corrupted: got %q", string(rawBigIntAfter))
	}
	reloadedEnv, _, _ := reloaded.Object("env")
	if v, ok := reloadedEnv.String("NEW_VAR"); !ok || v != "value" {
		t.Fatalf("NEW_VAR = (%q, %v), expected value", v, ok)
	}
	if v, ok := reloadedEnv.String("KEEP_USER"); !ok || v != "hello" {
		t.Fatalf("KEEP_USER = (%q, %v), expected hello", v, ok)
	}

	if err := reloaded.SetRaw("bad", json.RawMessage("{invalid")); err == nil {
		t.Fatal("expected error for invalid SetRaw json")
	}
}

func TestWithFileLock_MutualExclusionDeadPIDReclaimAndCancel(t *testing.T) {
	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "session.lock")
	ctx := context.Background()

	// 1. Concurrent goroutines serialize cleanly.
	var active atomic.Int32
	var maxConcurrent atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := WithFileLock(
				ctx,
				lockPath,
				LockOptions{
					Timeout:        5 * time.Second,
					IsProcessAlive: func(int) bool { return true },
				},
				func() error {
					cur := active.Add(1)
					for {
						prev := maxConcurrent.Load()
						if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(25 * time.Millisecond)
					active.Add(-1)
					return nil
				},
			)
			if err != nil {
				t.Errorf("concurrent WithFileLock error: %v", err)
			}
		}()
	}
	wg.Wait()
	if maxConcurrent.Load() != 1 {
		t.Fatalf("expected mutual exclusion (maxConcurrent=1), got %d", maxConcurrent.Load())
	}

	// 2. Dead PID lock is reclaimed after DeadPIDGrace.
	if err := os.WriteFile(lockPath, []byte("999999:1234:deadbeef\n"), 0o600); err != nil {
		t.Fatalf("seed dead lock: %v", err)
	}
	past := time.Now().Add(-2 * time.Second)
	_ = os.Chtimes(lockPath, past, past)

	isReclaimed := false
	err := WithFileLock(
		ctx,
		lockPath,
		LockOptions{
			Timeout:        2 * time.Second,
			DeadPIDGrace:   50 * time.Millisecond,
			IsProcessAlive: func(pid int) bool { return pid != 999999 },
		},
		func() error {
			isReclaimed = true
			return nil
		},
	)
	if err != nil || !isReclaimed {
		t.Fatalf("expected dead PID lock reclamation, got reclaimed=%v err=%v", isReclaimed, err)
	}

	// 3. Live PID lock is NEVER broken and respects context cancellation.
	if err := os.WriteFile(lockPath, []byte("424242:1234:livebeef\n"), 0o600); err != nil {
		t.Fatalf("seed live lock: %v", err)
	}
	_ = os.Chtimes(lockPath, past, past)

	cancelCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	err = WithFileLock(
		cancelCtx,
		lockPath,
		LockOptions{
			Timeout:        5 * time.Second,
			DeadPIDGrace:   10 * time.Millisecond,
			IsProcessAlive: func(int) bool { return true },
		},
		func() error { return nil },
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on live lock, got %v", err)
	}
}
