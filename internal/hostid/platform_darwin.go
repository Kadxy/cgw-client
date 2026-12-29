//go:build darwin

package hostid

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const ioregTimeout = 2 * time.Second

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func configureDetachedCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// readHardwareMachineID reads macOS IOPlatformUUID from IORegistry (no root required).
func readHardwareMachineID() string {
	ctx, cancel := context.WithTimeout(context.Background(), ioregTimeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	return parseIOPlatformUUID(string(out))
}

func parseIOPlatformUUID(raw string) string {
	for line := range strings.SplitSeq(raw, "\n") {
		if !strings.Contains(line, "IOPlatformUUID") {
			continue
		}
		parts := strings.Split(line, `"`)
		if len(parts) >= 4 {
			if id := strings.TrimSpace(parts[3]); id != "" {
				return id
			}
		}
	}
	return ""
}
