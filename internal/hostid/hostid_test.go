package hostid

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
)

func TestFingerprintDeterministicAndFormat(t *testing.T) {
	fp1, os1 := Fingerprint()
	fp2, os2 := Fingerprint()

	if len(fp1) != 64 {
		t.Fatalf("expected 64-char sha256 hex fingerprint, got len=%d (%q)", len(fp1), fp1)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint not deterministic: %q != %q", fp1, fp2)
	}
	if os1 != os2 || os1 == "" {
		t.Fatalf("normalized OS unstable or empty: %q vs %q", os1, os2)
	}
	if expected := NormalizedOS(); os1 != expected {
		t.Fatalf("Fingerprint OS = %q, expected %q", os1, expected)
	}

	hwA := computeFingerprint("darwin/arm64", "UUID-AAA", "host1", "/home/u1")
	hwB := computeFingerprint("darwin/arm64", "UUID-BBB", "host1", "/home/u1")
	fbA := computeFingerprint("darwin/arm64", "", "host1", "/home/u1")
	if hwA == hwB || hwA == fbA {
		t.Fatalf("distinct host inputs must yield distinct fingerprints: %q %q %q", hwA, hwB, fbA)
	}
}

func TestNormalizeOS(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "darwin", input: "darwin", expected: "darwin"},
		{name: "macos uppercase", input: "MacOS", expected: "darwin"},
		{name: "osx", input: "osx", expected: "darwin"},
		{name: "linux", input: "linux", expected: "linux"},
		{name: "windows", input: "windows", expected: "windows"},
		{name: "win32", input: "WIN32", expected: "windows"},
		{name: "unknown", input: "plan9", expected: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeOS(tc.input); got != tc.expected {
				t.Fatalf("NormalizeOS(%q) = %q, expected %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestProcessAlive(t *testing.T) {
	if !ProcessAlive(os.Getpid()) {
		t.Fatalf("expected current PID %d to be alive", os.Getpid())
	}
	if ProcessAlive(0) || ProcessAlive(-1) {
		t.Fatal("expected non-positive PIDs to report not alive")
	}

	// Spawn a short-lived process, wait for exit, then confirm ProcessAlive is false.
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "exit", "0")
	} else {
		cmd = exec.Command("true")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child process: %v", err)
	}
	deadPID := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait child process: %v", err)
	}
	if ProcessAlive(deadPID) {
		t.Fatalf("expected exited PID %d to report not alive", deadPID)
	}
}

func TestConfigureDetachedCmd(t *testing.T) {
	ConfigureDetachedCmd(nil)

	cmd := exec.Command("true")
	ConfigureDetachedCmd(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("expected ConfigureDetachedCmd to populate SysProcAttr")
	}
}
