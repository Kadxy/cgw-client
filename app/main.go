package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

const (
	shutdownTimeout    = 5 * time.Second
	initialSnapTimeout = 5 * time.Second
)

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// Crash-recovery watchdog mode MUST run before Wails or single-instance setup.
	if wdOpts, isWatchdog, err := claudecfg.ParseWatchdogArgs(os.Args[1:]); isWatchdog {
		if err != nil {
			slog.Error("invalid watchdog arguments", "err", err)
			os.Exit(1)
		}
		if err := claudecfg.RunWatchdog(context.Background(), wdOpts); err != nil {
			slog.Error("watchdog config restore failed", "err", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	targets, err := claudecfg.ResolveTargets("", "", "")
	if err != nil {
		logger.Error("failed to resolve runtime paths", "err", err)
		os.Exit(1)
	}

	guard, err := AcquireInstanceGuard(context.Background(), targets.StateDir, nil)
	if err != nil {
		if errors.Is(err, ErrAlreadyRunning) {
			// Existing instance was signaled to reveal its tray popover.
			os.Exit(0)
		}
		logger.Error("failed to acquire single-instance lock", "err", err)
		os.Exit(1)
	}
	defer guard.Release()

	assetsFS, err := frontendFS()
	if err != nil {
		logger.Error("failed to load embedded frontend assets", "err", err)
		os.Exit(1)
	}

	var (
		stateMu   sync.RWMutex
		app       *application.App
		trayCtl   *trayController
		snapCache snapshotCache
	)

	handleStateChange := func(snap cgwruntime.Snapshot) {
		snapCache.Store(snap)

		stateMu.RLock()
		wailsApp := app
		tc := trayCtl
		stateMu.RUnlock()

		if tc != nil {
			tc.Sync(snap)
		}
		if wailsApp != nil {
			wailsApp.Event.Emit(statusEventName, snap)
		}
	}

	controller, err := cgwruntime.New(cgwruntime.Options{
		Mode:            claudecfg.ModeProxy,
		ClientVersion:   version,
		CanFallbackPort: true,
		UseWatchdog:     true,
		OnChange:        handleStateChange,
		Logger:          logger,
	})
	if err != nil {
		logger.Error("failed to initialize gateway controller", "err", err)
		os.Exit(1)
	}

	initCtx, cancelInit := context.WithTimeout(context.Background(), initialSnapTimeout)
	initialSnap, _ := controller.Snapshot(initCtx)
	cancelInit()
	snapCache.Store(initialSnap)

	service := NewGatewayService(controller, nil, logger)

	wailsApp := application.New(application.Options{
		Name:        "CGW Desktop",
		Description: "CGW 安全加密网关桌面客户端",
		Icon:        appIconPNG,
		Logger:      logger,
		LogLevel:    slog.LevelWarn,
		Services: []application.Service{
			application.NewService(service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assetsFS),
			Middleware: newBootstrapMiddleware(
				assetsFS,
				platformName(runtime.GOOS),
				snapCache.Load,
			),
			DisableLogging: true,
		},
		Mac: application.MacOptions{
			ActivationPolicy: application.ActivationPolicyAccessory,
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		OnShutdown: func() {
			ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			_ = service.shutdown(ctx)
			guard.Release()
		},
	})

	stateMu.Lock()
	app = wailsApp
	stateMu.Unlock()

	service.setQuitHandler(func() {
		wailsApp.Quit()
	})

	window := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:                       "popover",
		Title:                      "CGW Desktop",
		Width:                      popoverWidth,
		Height:                     popoverDefaultHeight,
		Frameless:                  true,
		DisableResize:              true,
		AlwaysOnTop:                true,
		Hidden:                     true,
		HideOnFocusLost:            true,
		HideOnEscape:               false,
		DefaultContextMenuDisabled: true,
		BackgroundType:             application.BackgroundTypeTranslucent,
		BackgroundColour:           application.NewRGBA(0, 0, 0, 0),
		URL:                        "/",
		Mac: application.MacWindow{
			Backdrop:            application.MacBackdropTranslucent,
			TranslucentMaterial: application.NSVisualEffectMaterialPopover,
			CornerType:          application.MacWindowCornerTypeRounded,
			CornerRadius:        popoverCornerRadius,
			CollectionBehavior: application.MacWindowCollectionBehaviorCanJoinAllSpaces |
				application.MacWindowCollectionBehaviorFullScreenAuxiliary |
				application.MacWindowCollectionBehaviorTransient |
				application.MacWindowCollectionBehaviorIgnoresCycle,
		},
		Windows: application.WindowsWindow{
			HiddenOnTaskbar: true,
			Theme:           application.SystemDefault,
			BackdropType:    application.Acrylic,
		},
	})

	systray := wailsApp.SystemTray.New()
	systray.AttachWindow(window).WindowOffset(popoverTrayGap)

	popover := newPopoverController(window, systray, logger)
	popover.setupPlatformHooks()
	systray.OnClick(popover.Toggle)

	window.OnWindowEvent(events.Common.WindowLostFocus, func(_ *application.WindowEvent) {
		popover.NoteLostFocus()
	})
	window.OnWindowEvent(events.Common.WindowShow, func(_ *application.WindowEvent) {
		popover.EnsurePositioned()
	})

	wailsApp.Event.On(readyEventName, func(ev *application.CustomEvent) {
		h, _ := parseResizeEventHeight(ev.Data)
		popover.MarkContentReady(h)
	})
	wailsApp.Event.On(resizeEventName, func(ev *application.CustomEvent) {
		if h, ok := parseResizeEventHeight(ev.Data); ok {
			popover.ResizeHeight(h)
		}
	})
	wailsApp.Event.On(hideEventName, func(_ *application.CustomEvent) {
		popover.Hide()
	})

	requestQuitFromTray := func() {
		if snap, ok := snapCache.Load(); ok && !snap.IsConnected {
			go func() {
				if err := service.Quit(context.Background()); err != nil {
					logger.Warn("tray quit reported error", "err", err)
				}
			}()
			return
		}
		popover.ShowThen(func() {
			wailsApp.Event.Emit(requestQuitEventName)
		})
	}

	tc := newTrayController(systray, service, popover.Show, requestQuitFromTray, logger)
	stateMu.Lock()
	trayCtl = tc
	stateMu.Unlock()

	guard.SetActivateHandler(func() {
		popover.Show()
	})

	tc.Sync(initialSnap)

	startupCtx, cancelStartup := context.WithCancel(context.Background())
	defer cancelStartup()

	startHidden := slices.Contains(os.Args[1:], "--background")
	wailsApp.Event.OnApplicationEvent(
		events.Common.ApplicationStarted,
		func(_ *application.ApplicationEvent) {
			if startHidden {
				go popover.ensureConfigured()
				return
			}
			go popover.ShowWhenReady(startupCtx)
		},
	)

	if err := wailsApp.Run(); err != nil {
		logger.Error("wails application exited with error", "err", err)
	}

	// Belt-and-suspenders synchronous shutdown if Run returned before OnShutdown fired.
	cleanCtx, cancelClean := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelClean()
	_ = service.shutdown(cleanCtx)
}
