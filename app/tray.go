package main

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

const trayActionTimeout = 15 * time.Second

type trayController struct {
	tray          *application.SystemTray
	service       *GatewayService
	onShowPanel   func()
	onRequestQuit func()
	logger        *slog.Logger

	mu               sync.Mutex
	isLastConnected  bool
	hasIconApplied   bool
	lastMenuKey      string
	lastTooltipValue string
}

func newTrayController(
	tray *application.SystemTray,
	service *GatewayService,
	onShowPanel func(),
	onRequestQuit func(),
	logger *slog.Logger,
) *trayController {
	if logger == nil {
		logger = slog.Default()
	}
	return &trayController{
		tray:          tray,
		service:       service,
		onShowPanel:   onShowPanel,
		onRequestQuit: onRequestQuit,
		logger:        logger,
	}
}

// Sync updates the system tray icon, tooltip, and native right-click menu to reflect snap.
func (t *trayController) Sync(snap cgwruntime.Snapshot) {
	if t == nil || t.tray == nil {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.hasIconApplied || t.isLastConnected != snap.IsConnected {
		t.applyIconLocked(snap.IsConnected)
		t.hasIconApplied = true
		t.isLastConnected = snap.IsConnected
	}

	tooltip := buildTrayTooltip(snap)
	if tooltip != t.lastTooltipValue {
		t.tray.SetTooltip(tooltip)
		t.lastTooltipValue = tooltip
	}

	menuKey := buildTrayMenuKey(snap)
	if menuKey != t.lastMenuKey {
		t.tray.SetMenu(t.buildMenu(snap))
		t.lastMenuKey = menuKey
	}
}

func (t *trayController) applyIconLocked(isConnected bool) {
	template, light, dark := trayIcons(isConnected)
	if runtime.GOOS == "darwin" {
		t.tray.SetTemplateIcon(template)
		return
	}
	t.tray.SetIcon(light)
	t.tray.SetDarkModeIcon(dark)
}

func (t *trayController) buildMenu(snap cgwruntime.Snapshot) *application.Menu {
	menu := application.NewMenu()

	statusLabel := buildTrayStatusHeader(snap)
	statusItem := menu.Add(statusLabel)
	statusItem.SetEnabled(false)

	menu.AddSeparator()

	if snap.HasProfile {
		toggleLabel := "连接网关"
		if snap.IsConnected {
			toggleLabel = "断开连接"
		}
		isConnected := snap.IsConnected
		menu.Add(toggleLabel).OnClick(func(_ *application.Context) {
			go t.runToggle(isConnected)
		})
	} else {
		noProfileItem := menu.Add("请先打开面板添加激活码")
		noProfileItem.SetEnabled(false)
	}

	if len(snap.Profiles) > 0 {
		sub := menu.AddSubmenu("切换配置")
		for _, prof := range snap.Profiles {
			profileID := prof.ID
			label := profileMenuLabel(prof)
			isActive := profileID == snap.ActiveProfileID
			sub.AddRadio(label, isActive).OnClick(func(_ *application.Context) {
				if isActive {
					return
				}
				go t.runSwitchProfile(profileID)
			})
		}
	}

	menu.Add("打开面板").OnClick(func(_ *application.Context) {
		if t.onShowPanel != nil {
			t.onShowPanel()
			return
		}
		t.tray.ShowWindow()
	})

	menu.AddSeparator()

	if snap.IsConfigDirty && !snap.IsConnected {
		menu.Add("清理残留配置").OnClick(func(_ *application.Context) {
			go t.runRestore()
		})
	}

	menu.Add("退出 CGW Desktop").OnClick(func(_ *application.Context) {
		go t.runQuit()
	})

	return menu
}

func (t *trayController) runToggle(wasConnected bool) {
	ctx, cancel := context.WithTimeout(context.Background(), trayActionTimeout)
	defer cancel()

	var err error
	if wasConnected {
		_, err = t.service.Disconnect(ctx)
	} else {
		_, err = t.service.Connect(ctx)
	}
	if err != nil {
		t.logger.Warn("tray toggle failed", "wasConnected", wasConnected, "err", err)
	}
}

func (t *trayController) runSwitchProfile(profileID string) {
	ctx, cancel := context.WithTimeout(context.Background(), trayActionTimeout)
	defer cancel()

	if _, err := t.service.SwitchProfile(ctx, profileID); err != nil {
		t.logger.Warn("tray profile switch failed", "profileId", profileID, "err", err)
	}
}

func (t *trayController) runRestore() {
	ctx, cancel := context.WithTimeout(context.Background(), trayActionTimeout)
	defer cancel()

	if _, err := t.service.Restore(ctx); err != nil {
		t.logger.Warn("tray restore failed", "err", err)
	}
}

func (t *trayController) runQuit() {
	if t.onRequestQuit != nil {
		t.onRequestQuit()
		return
	}
	if err := t.service.Quit(context.Background()); err != nil {
		t.logger.Warn("tray quit reported error", "err", err)
	}
}

func activeProfileSummary(snap cgwruntime.Snapshot) (cgwruntime.ProfileSummary, bool) {
	for _, p := range snap.Profiles {
		if p.ID == snap.ActiveProfileID {
			return p, true
		}
	}
	if len(snap.Profiles) > 0 {
		return snap.Profiles[0], true
	}
	return cgwruntime.ProfileSummary{}, false
}

func formatPlanDisplay(planType, rateLimitTier string) string {
	combined := strings.ToLower(strings.TrimSpace(planType) + " " + strings.TrimSpace(rateLimitTier))
	switch {
	case strings.Contains(combined, "max_20"), strings.Contains(combined, "max20"):
		return "Max 20x"
	case strings.Contains(combined, "max_5"), strings.Contains(combined, "max5"):
		return "Max 5x"
	case strings.Contains(combined, "max"), strings.Contains(combined, "ultra"):
		return "Max"
	case strings.Contains(combined, "pro"):
		return "Pro"
	case strings.Contains(combined, "team"):
		return "Team"
	case strings.Contains(combined, "enterprise"):
		return "Enterprise"
	default:
		return ""
	}
}

func profileMenuLabel(p cgwruntime.ProfileSummary) string {
	plan := formatPlanDisplay(p.PlanType, p.RateLimitTier)
	if alias := strings.TrimSpace(p.LocalAlias); alias != "" {
		if plan != "" {
			return fmt.Sprintf("%s (%s)", alias, plan)
		}
		return alias
	}
	email := strings.TrimSpace(p.DisplayEmail)
	if email != "" && !strings.HasSuffix(strings.ToLower(email), "@workspace.local") {
		if plan != "" {
			return fmt.Sprintf("%s (%s)", email, plan)
		}
		return email
	}
	shortID := strings.TrimPrefix(strings.TrimSpace(p.ID), "profile_")
	if plan != "" {
		if shortID != "" {
			return fmt.Sprintf("Claude %s · %s", plan, shortID)
		}
		return "Claude " + plan
	}
	if shortID != "" {
		return shortID
	}
	return "Claude 账号"
}

func buildTrayTooltip(snap cgwruntime.Snapshot) string {
	if snap.IsConnected {
		if p, ok := activeProfileSummary(snap); ok {
			return fmt.Sprintf("CGW Desktop — 已连接 (%s)", profileMenuLabel(p))
		}
		return "CGW Desktop — 已连接"
	}
	if snap.HasProfile {
		return "CGW Desktop — 未连接"
	}
	return "CGW Desktop — 未配置"
}

func buildTrayStatusHeader(snap cgwruntime.Snapshot) string {
	if snap.IsConnected {
		if p, ok := activeProfileSummary(snap); ok {
			return fmt.Sprintf("已连接 · %s", profileMenuLabel(p))
		}
		return "已连接"
	}
	if snap.HasProfile {
		if p, ok := activeProfileSummary(snap); ok {
			return fmt.Sprintf("未连接 · %s", profileMenuLabel(p))
		}
		return "未连接"
	}
	return "未配置激活码"
}

func buildTrayMenuKey(snap cgwruntime.Snapshot) string {
	var b strings.Builder
	fmt.Fprintf(
		&b,
		"%t|%t|%t|%t|%s|",
		snap.IsConnected,
		snap.HasProfile,
		snap.IsConfigPatched,
		snap.IsConfigDirty,
		snap.ActiveProfileID,
	)
	for _, p := range snap.Profiles {
		fmt.Fprintf(&b, "%s:%s:%s:%s;", p.ID, p.LocalAlias, p.PlanType, p.RateLimitTier)
	}
	return b.String()
}
