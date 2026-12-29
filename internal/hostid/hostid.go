// Package hostid computes deterministic per-host hardware fingerprints,
// normalizes client OS identifiers for CGW servers, and provides
// cross-platform process liveness and detached-subprocess helpers.
package hostid

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

var (
	hwIDOnce   sync.Once
	cachedHWID string
)

// Fingerprint returns a deterministic SHA-256 hex fingerprint derived from the physical
// host's hardware UUID (macOS IOPlatformUUID / Windows MachineGuid / Linux machine-id)
// plus GOOS/GOARCH, along with the normalized client OS string ("darwin", "linux", "windows").
func Fingerprint() (fpHex string, normalizedOS string) {
	hwIDOnce.Do(func() {
		cachedHWID = strings.TrimSpace(readHardwareMachineID())
	})
	hostArch := runtime.GOOS + "/" + runtime.GOARCH
	hostname, _ := os.Hostname()
	home, _ := os.UserHomeDir()
	return computeFingerprint(hostArch, cachedHWID, hostname, home), NormalizedOS()
}

func computeFingerprint(hostArch, rawHWID, hostname, home string) string {
	trimmedHW := strings.TrimSpace(rawHWID)
	source := "hw:" + trimmedHW
	if trimmedHW == "" {
		source = "fallback:" + strings.TrimSpace(hostname) + "|" + strings.TrimSpace(home)
	}
	sum := sha256.Sum256([]byte("cgw-host-fp-v1|" + hostArch + "|" + source))
	return hex.EncodeToString(sum[:])
}

// NormalizedOS returns the normalized OS name ("darwin", "linux", or "windows").
func NormalizedOS() string {
	if norm := NormalizeOS(runtime.GOOS); norm != "" {
		return norm
	}
	return runtime.GOOS
}

// NormalizeOS normalizes an OS string into "darwin", "linux", or "windows" (or "" if unrecognized).
func NormalizeOS(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "darwin", "macos", "osx":
		return "darwin"
	case "linux":
		return "linux"
	case "windows", "win32", "win":
		return "windows"
	default:
		return ""
	}
}

// ProcessAlive reports whether a process with the given PID is currently running.
func ProcessAlive(pid int) bool {
	return processAlive(pid)
}

// ConfigureDetachedCmd configures cmd so it runs in its own session / process group
// (and without a console window on Windows) to survive parent Ctrl+C or terminal closure.
func ConfigureDetachedCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	configureDetachedCmd(cmd)
}
