package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Kadxy/cgw-client/internal/hostid"
)

const (
	instanceLockFileName   = "app.lock"
	instanceAcquireRetries = 15
	instanceNotifyTimeout  = 500 * time.Millisecond
	instanceLockWriteGrace = 250 * time.Millisecond
	instanceRetryInterval  = 25 * time.Millisecond
)

// ErrAlreadyRunning indicates another instance of the tray client owns the lock.
var ErrAlreadyRunning = errors.New("app: another instance is already running")

type instanceLockPayload struct {
	PID        int    `json:"pid"`
	NotifyAddr string `json:"notifyAddr"`
	Token      string `json:"token"`
}

// InstanceGuard enforces single-instance execution across macOS, Windows, and Linux
// while allowing a second launch to wake and reveal the running instance's popover.
type InstanceGuard struct {
	lockPath string
	token    string
	listener net.Listener

	mu         sync.Mutex
	onActivate func()
	isReleased bool
}

// AcquireInstanceGuard claims the per-state-dir instance lock. If an alive instance already
// owns the lock, AcquireInstanceGuard signals it to surface its window and returns ErrAlreadyRunning.
func AcquireInstanceGuard(
	ctx context.Context,
	stateDir string,
	onActivate func(),
) (*InstanceGuard, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("app: state dir is empty")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("app: create state dir: %w", err)
	}

	token, err := generateInstanceToken()
	if err != nil {
		return nil, fmt.Errorf("app: generate instance token: %w", err)
	}

	lc := net.ListenConfig{}
	listener, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("app: bind single-instance notifier: %w", err)
	}

	payload := instanceLockPayload{
		PID:        os.Getpid(),
		NotifyAddr: listener.Addr().String(),
		Token:      token,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("app: marshal instance lock: %w", err)
	}

	lockPath := filepath.Join(stateDir, instanceLockFileName)
	if err := claimInstanceLockFile(ctx, lockPath, raw); err != nil {
		_ = listener.Close()
		return nil, err
	}

	guard := &InstanceGuard{
		lockPath:   lockPath,
		token:      token,
		listener:   listener,
		onActivate: onActivate,
	}
	go guard.serveNotifications()
	return guard, nil
}

// SetActivateHandler updates the callback invoked when a second launch requests focus.
func (g *InstanceGuard) SetActivateHandler(fn func()) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.onActivate = fn
	g.mu.Unlock()
}

// Release stops the focus listener and removes the lock file if still owned by this instance.
func (g *InstanceGuard) Release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.isReleased {
		g.mu.Unlock()
		return
	}
	g.isReleased = true
	ln := g.listener
	g.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}

	existing, err := readInstanceLock(g.lockPath)
	if err == nil && existing.Token == g.token {
		_ = os.Remove(g.lockPath)
	}
}

func (g *InstanceGuard) serveNotifications() {
	for {
		conn, err := g.listener.Accept()
		if err != nil {
			return
		}
		go g.handleNotifyConn(conn)
	}
}

func (g *InstanceGuard) handleNotifyConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	if err := conn.SetReadDeadline(time.Now().Add(instanceNotifyTimeout)); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return
	}
	if strings.TrimSpace(line) != g.token {
		return
	}

	g.mu.Lock()
	handler := g.onActivate
	g.mu.Unlock()
	if handler != nil {
		handler()
	}
}

func claimInstanceLockFile(ctx context.Context, lockPath string, data []byte) error {
	for range instanceAcquireRetries {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, writeErr := f.Write(data)
			closeErr := f.Close()
			if writeErr != nil {
				_ = os.Remove(lockPath)
				return fmt.Errorf("app: write instance lock: %w", writeErr)
			}
			if closeErr != nil {
				_ = os.Remove(lockPath)
				return fmt.Errorf("app: close instance lock: %w", closeErr)
			}
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("app: create instance lock: %w", err)
		}

		existing, readErr := readInstanceLock(lockPath)
		if readErr == nil && existing.PID > 0 && hostid.ProcessAlive(existing.PID) {
			notifyExistingInstance(ctx, existing)
			return ErrAlreadyRunning
		}

		// Protect a freshly created lock file that another instance may still be writing
		// between O_CREATE|O_EXCL and f.Write (matching internal/fileio lock grace).
		if readErr != nil {
			if info, statErr := os.Stat(lockPath); statErr == nil &&
				time.Since(info.ModTime()) < instanceLockWriteGrace {
				if err := sleepWithContext(ctx, instanceRetryInterval); err != nil {
					return err
				}
				continue
			}
		}

		// Stale or corrupt lock from a dead process: reclaim and retry.
		if removeErr := os.Remove(lockPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("app: remove stale instance lock: %w", removeErr)
		}
	}
	return ErrAlreadyRunning
}

func readInstanceLock(lockPath string) (instanceLockPayload, error) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return instanceLockPayload{}, err
	}
	var payload instanceLockPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return instanceLockPayload{}, err
	}
	return payload, nil
}

func notifyExistingInstance(ctx context.Context, target instanceLockPayload) {
	addr := strings.TrimSpace(target.NotifyAddr)
	token := strings.TrimSpace(target.Token)
	if addr == "" || token == "" {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, instanceNotifyTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetWriteDeadline(time.Now().Add(instanceNotifyTimeout))
	_, _ = conn.Write([]byte(token + "\n"))
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func generateInstanceToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
