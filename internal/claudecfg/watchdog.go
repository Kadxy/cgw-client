package claudecfg

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kadxy/cgw-client/internal/hostid"
)

const (
	// WatchdogFlag identifies the internal crash-recovery watchdog mode on process startup.
	WatchdogFlag = "--internal-watchdog"

	watchdogDisarmToken  = "CLEAN"
	watchdogWaitOnDisarm = 2 * time.Second
)

// WatchdogOptions configures spawning or running the companion crash-recovery watchdog.
type WatchdogOptions struct {
	Executable string
	ExtraArgs  []string
	ClaudeDir  string
	HomeDir    string
	StateDir   string
	ParentPID  int
}

// Watchdog holds a running companion watchdog subprocess tethered via an anonymous stdin pipe.
// If the parent process crashes or receives SIGKILL, the OS immediately closes the pipe and the
// watchdog restores ~/.claude/* within milliseconds.
type Watchdog struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

// StartWatchdog spawns the current executable (or opts.Executable) in --internal-watchdog mode.
func StartWatchdog(opts WatchdogOptions) (*Watchdog, error) {
	executable := strings.TrimSpace(opts.Executable)
	if executable == "" {
		self, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("claudecfg: resolve executable: %w", err)
		}
		executable = self
	}

	targets, err := ResolveTargets(opts.ClaudeDir, opts.HomeDir, opts.StateDir)
	if err != nil {
		return nil, err
	}

	parentPID := opts.ParentPID
	if parentPID <= 0 {
		parentPID = os.Getpid()
	}

	args := make([]string, 0, len(opts.ExtraArgs)+9)
	args = append(args, opts.ExtraArgs...)
	args = append(
		args,
		WatchdogFlag,
		"--claude-dir", targets.ClaudeDir,
		"--home-dir", targets.HomeDir,
		"--state-dir", targets.StateDir,
		"--parent-pid", strconv.Itoa(parentPID),
	)

	cmd := exec.Command(executable, args...)
	hostid.ConfigureDetachedCmd(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("claudecfg: create watchdog stdin pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("claudecfg: start watchdog: %w", err)
	}

	return &Watchdog{
		cmd:   cmd,
		stdin: stdin,
	}, nil
}

// Disarm signals the watchdog that the parent exited cleanly and already restored state.
func (w *Watchdog) Disarm() {
	if w == nil {
		return
	}
	if w.stdin != nil {
		_, _ = io.WriteString(w.stdin, watchdogDisarmToken+"\n")
		_ = w.stdin.Close()
		w.stdin = nil
	}
	if w.cmd == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_ = w.cmd.Wait()
		close(done)
	}()

	timer := time.NewTimer(watchdogWaitOnDisarm)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// ParseWatchdogArgs checks whether args contain --internal-watchdog and extracts WatchdogOptions.
func ParseWatchdogArgs(args []string) (WatchdogOptions, bool, error) {
	idx := slices.Index(args, WatchdogFlag)
	if idx < 0 {
		return WatchdogOptions{}, false, nil
	}

	fs := flag.NewFlagSet("internal-watchdog", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var opts WatchdogOptions
	fs.StringVar(&opts.ClaudeDir, "claude-dir", "", "claude config dir")
	fs.StringVar(&opts.HomeDir, "home-dir", "", "home dir")
	fs.StringVar(&opts.StateDir, "state-dir", "", "cgw state dir")
	fs.IntVar(&opts.ParentPID, "parent-pid", 0, "parent process id")

	if err := fs.Parse(args[idx+1:]); err != nil {
		return WatchdogOptions{}, true, fmt.Errorf("claudecfg: parse watchdog args: %w", err)
	}
	return opts, true, nil
}

// RunWatchdog blocks on stdin until either the parent writes "CLEAN" (clean exit)
// or the OS closes the pipe due to parent crash/SIGKILL, triggering immediate Restore().
func RunWatchdog(ctx context.Context, opts WatchdogOptions) error {
	return runWatchdogWithReader(ctx, os.Stdin, opts)
}

func runWatchdogWithReader(ctx context.Context, r io.Reader, opts WatchdogOptions) error {
	if ctx == nil {
		ctx = context.TODO()
	}
	if r == nil {
		return errors.New("claudecfg: watchdog stdin reader is nil")
	}
	data, _ := io.ReadAll(r)
	if strings.Contains(string(data), watchdogDisarmToken) {
		return nil
	}
	_, err := Restore(ctx, RestoreOptions{
		ClaudeDir:   opts.ClaudeDir,
		HomeDir:     opts.HomeDir,
		StateDir:    opts.StateDir,
		ExpectedPID: opts.ParentPID,
	})
	return err
}
