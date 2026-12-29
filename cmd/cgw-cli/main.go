// Command cgw-cli provides a zero-daemon CLI for enrolling, switching, inspecting,
// and restoring Claude Code direct-mTLS gateway configurations backed by ~/.cgw/.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/runtime"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

type cliConfig struct {
	controlURL string
	claudeDir  string
	homeDir    string
	stateDir   string
	keySeed    string
}

func main() {
	exitCode := run(
		context.Background(),
		os.Args[1:],
		os.Stdout,
		os.Stderr,
		defaultCLIConfig(),
	)
	os.Exit(exitCode)
}

func defaultCLIConfig() cliConfig {
	controlURL := strings.TrimSpace(os.Getenv(runtime.EnvControlURL))
	if controlURL == "" {
		controlURL = enroll.DefaultControlURL
	}
	return cliConfig{
		controlURL: controlURL,
	}
}

func run(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "cgw-cli %s\n", version)
		return 0
	case "enroll":
		return runEnroll(
			ctx,
			rest,
			stdout,
			stderr,
			cfg,
		)
	case "use":
		return runUse(
			ctx,
			rest,
			stdout,
			stderr,
			cfg,
		)
	case "status":
		return runStatus(
			ctx,
			rest,
			stdout,
			stderr,
			cfg,
		)
	case "restore":
		return runRestore(
			ctx,
			rest,
			stdout,
			stderr,
			cfg,
		)
	case "remove", "rm":
		return runRemove(
			ctx,
			rest,
			stdout,
			stderr,
			cfg,
		)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 2
	}
}

func newDirectController(cfg cliConfig, controlURLOverride string) (*runtime.Controller, error) {
	controlURL := strings.TrimSpace(controlURLOverride)
	if controlURL == "" {
		controlURL = cfg.controlURL
	}
	return runtime.New(runtime.Options{
		Mode:          claudecfg.ModeDirect,
		ControlURL:    controlURL,
		ClientVersion: version,
		ClaudeDir:     cfg.claudeDir,
		HomeDir:       cfg.homeDir,
		StateDir:      cfg.stateDir,
		KeySeed:       cfg.keySeed,
		Logger:        slog.New(slog.DiscardHandler),
	})
}

func runEnroll(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var controlURL, alias string
	fs.StringVar(&controlURL, "url", "", "control plane base URL")
	fs.StringVar(&controlURL, "control-url", "", "control plane base URL")
	fs.StringVar(&alias, "name", "", "optional local alias for this profile")

	flagArgs, posArgs := partitionArgs(args, map[string]bool{
		"url":         true,
		"control-url": true,
		"name":        true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	posArgs = append(posArgs, fs.Args()...)

	rawCode := strings.TrimSpace(strings.Join(posArgs, " "))
	if rawCode == "" {
		_, _ = fmt.Fprintln(
			stderr,
			"error: enroll code is required (usage: cgw-cli enroll <code...> [--url <url>] [--name <alias>])",
		)
		return 2
	}

	ctrl, err := newDirectController(cfg, controlURL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	prof, err := ctrl.Enroll(ctx, runtime.EnrollOptions{
		Code:       rawCode,
		ControlURL: controlURL,
		Alias:      alias,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Enrolled and activated profile %s (%s)\n", prof.DisplayLabel(), prof.ProfileID)
	if prof.DisplayEmail != "" {
		_, _ = fmt.Fprintf(stdout, "  Account:  %s\n", prof.DisplayEmail)
	}
	if prof.PlanType != "" {
		_, _ = fmt.Fprintf(stdout, "  Plan:     %s\n", prof.PlanType)
	}
	_, _ = fmt.Fprintf(stdout, "  Gateway:  %s\n", prof.GatewayAddr())
	if !prof.CertExpiresAt.IsZero() {
		_, _ = fmt.Fprintf(stdout, "  Expires:  %s\n", prof.CertExpiresAt.UTC().Format("2006-01-02"))
	}

	if snap, snapErr := ctrl.Snapshot(ctx); snapErr == nil && snap.HasMacKeychainCreds {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", snap.KeychainNote)
	}
	return 0
}

func runUse(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	fs := flag.NewFlagSet("use", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	ctrl, err := newDirectController(cfg, "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	if fs.NArg() == 0 {
		snap, snapErr := ctrl.Snapshot(ctx)
		if snapErr != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(snapErr))
			return 1
		}
		printProfileTable(stdout, snap)
		return 0
	}

	target := strings.TrimSpace(strings.Join(fs.Args(), " "))
	prof, err := ctrl.UseProfile(ctx, target)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Switched active profile to %s (%s)\n", prof.DisplayLabel(), prof.ProfileID)
	if prof.DisplayEmail != "" {
		_, _ = fmt.Fprintf(stdout, "  Account:  %s\n", prof.DisplayEmail)
	}
	if prof.PlanType != "" {
		_, _ = fmt.Fprintf(stdout, "  Plan:     %s\n", prof.PlanType)
	}
	_, _ = fmt.Fprintf(stdout, "  Gateway:  %s\n", prof.GatewayAddr())
	return 0
}

func runStatus(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var isJSON bool
	fs.BoolVar(&isJSON, "json", false, "output status as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	ctrl, err := newDirectController(cfg, "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	snap, snapErr := ctrl.Snapshot(ctx)
	if snapErr != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(snapErr))
		return 1
	}

	if isJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	printStatusText(stdout, snap)
	return 0
}

func runRestore(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var isPurgeAll bool
	fs.BoolVar(&isPurgeAll, "all", false, "also remove all stored profiles and ~/.cgw state")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	ctrl, err := newDirectController(cfg, "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	isRestored, err := ctrl.Restore(ctx, isPurgeAll)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	switch {
	case isRestored && isPurgeAll:
		_, _ = fmt.Fprintln(stdout, "Restored Claude Code configuration and purged all saved profiles.")
	case isRestored:
		_, _ = fmt.Fprintln(stdout, "Restored Claude Code configuration to pre-gateway defaults.")
	case isPurgeAll:
		_, _ = fmt.Fprintln(stdout, "No active session found; purged all saved profiles and state.")
	default:
		_, _ = fmt.Fprintln(stdout, "Claude Code configuration is already clean (no active gateway session).")
	}
	return 0
}

func runRemove(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	cfg cliConfig,
) int {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "error: profile name or ID is required (usage: cgw-cli remove <profile>)")
		return 2
	}

	ctrl, err := newDirectController(cfg, "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	target := strings.TrimSpace(strings.Join(fs.Args(), " "))
	removed, err := ctrl.RemoveProfile(ctx, target)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", runtime.FriendlyError(err))
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Removed profile %s (%s)\n", removed.DisplayLabel(), removed.ProfileID)
	if snap, snapErr := ctrl.Snapshot(ctx); snapErr == nil {
		if snap.ActiveProfileID != "" {
			if active, ok := findSummaryByID(snap.Profiles, snap.ActiveProfileID); ok {
				_, _ = fmt.Fprintf(stdout, "  Active profile: %s (%s)\n", active.Name, active.ID)
			}
		} else {
			_, _ = fmt.Fprintln(stdout, "  No saved profiles remaining; Claude Code configuration restored.")
		}
	}
	return 0
}

func printProfileTable(w io.Writer, snap runtime.Snapshot) {
	if len(snap.Profiles) == 0 {
		_, _ = fmt.Fprintln(w, "No saved profiles. Run `cgw-cli enroll <code...>` to add one.")
		return
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, " \tNAME\tPLAN\tEMAIL\tGATEWAY\tID")
	for _, p := range snap.Profiles {
		marker := " "
		if snap.IsConfigPatched && p.ID == snap.ActiveProfileID {
			marker = "*"
		}
		plan := fallbackDash(p.PlanType)
		email := fallbackDash(p.DisplayEmail)
		gateway := formatGateway(p.GatewayHost, p.GatewayPort)
		_, _ = fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\n",
			marker,
			p.Name,
			plan,
			email,
			gateway,
			p.ID,
		)
	}
	_ = tw.Flush()
}

func printStatusText(w io.Writer, snap runtime.Snapshot) {
	stateLabel := "inactive"
	switch {
	case snap.IsConfigPatched:
		stateLabel = "active"
	case snap.IsConfigDirty:
		stateLabel = "dirty (run `cgw-cli restore`)"
	}

	_, _ = fmt.Fprintf(w, "Status:      %s\n", stateLabel)
	_, _ = fmt.Fprintf(w, "Mode:        %s\n", fallbackDash(snap.Mode))
	_, _ = fmt.Fprintf(w, "Profiles:    %d\n", len(snap.Profiles))

	if active, ok := findSummaryByID(snap.Profiles, snap.ActiveProfileID); ok {
		_, _ = fmt.Fprintf(w, "Active:      %s (%s)\n", active.Name, active.ID)
		if active.PlanType != "" {
			_, _ = fmt.Fprintf(w, "Plan:        %s\n", active.PlanType)
		}
		if active.DisplayEmail != "" {
			_, _ = fmt.Fprintf(w, "Email:       %s\n", active.DisplayEmail)
		}
		_, _ = fmt.Fprintf(w, "Gateway:     %s\n", formatGateway(active.GatewayHost, active.GatewayPort))
		if active.CertExpiresAt != "" {
			_, _ = fmt.Fprintf(w, "Cert Expiry: %s\n", active.CertExpiresAt)
		}
	}

	if snap.ClaudeDir != "" {
		_, _ = fmt.Fprintf(w, "Claude Dir:  %s\n", snap.ClaudeDir)
	}
	if snap.StateDir != "" {
		_, _ = fmt.Fprintf(w, "State Dir:   %s\n", snap.StateDir)
	}
	if snap.HasMacKeychainCreds && snap.KeychainNote != "" {
		_, _ = fmt.Fprintf(w, "Keychain:    WARNING - %s\n", snap.KeychainNote)
	}
	if snap.LastError != "" {
		_, _ = fmt.Fprintf(w, "Last Error:  %s\n", snap.LastError)
	}
}

func findSummaryByID(profiles []runtime.ProfileSummary, id string) (runtime.ProfileSummary, bool) {
	for _, p := range profiles {
		if p.ID == id {
			return p, true
		}
	}
	return runtime.ProfileSummary{}, false
}

func formatGateway(host string, port int) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return "-"
	}
	if port <= 0 {
		port = 443
	}
	return net.JoinHostPort(trimmed, strconv.Itoa(port))
}

func fallbackDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}

// partitionArgs separates flags (including flags placed after positional arguments)
// from positional arguments so commands like `cgw-cli enroll enroll_abc --name work` work naturally.
func partitionArgs(args []string, valueFlags map[string]bool) ([]string, []string) {
	flagArgs := make([]string, 0, len(args))
	posArgs := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posArgs = append(posArgs, arg)
			continue
		}

		trimmed := strings.TrimLeft(arg, "-")
		name, _, hasInlineValue := strings.Cut(trimmed, "=")
		flagArgs = append(flagArgs, arg)
		if !hasInlineValue && valueFlags[name] && i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	return flagArgs, posArgs
}

func printUsage(w io.Writer) {
	controlHint := "Control-plane base URL (required unless passed via --url)"
	if def := enroll.New(enroll.Options{}).BaseURL(); def != "" {
		controlHint = fmt.Sprintf("Control-plane base URL (default: %s)", def)
	}
	_, _ = fmt.Fprintf(w, `cgw-cli - CGW CLI for direct mTLS configuration

Usage:
  cgw-cli enroll <code...> [--url <controlURL>] [--name <alias>]
  cgw-cli use [profile]
  cgw-cli status [--json]
  cgw-cli restore [--all]
  cgw-cli remove <profile>
  cgw-cli version

Environment:
  CGW_CONTROL_URL    %s
  CLAUDE_CONFIG_DIR  Override ~/.claude configuration directory
  CGW_HOME           Override ~/.cgw state directory
`, controlHint)
}
