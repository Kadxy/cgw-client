package main

import (
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestComputePopoverRect(t *testing.T) {
	// MacBook Pro 14" logical visible frame: 1512x945 (menu bar at top: y=945..982).
	mbpVisible := screenRect{X: 0, Y: 0, Width: 1512, Height: 945}

	tests := []struct {
		name      string
		anchor    popoverAnchorInfo
		width     float64
		height    float64
		wantX     float64
		wantY     float64
		wantH     float64
		checkDesc string
	}{
		{
			name: "centered under menubar status item",
			anchor: popoverAnchorInfo{
				hasTray:       true,
				trayRect:      screenRect{X: 1180, Y: 945, Width: 28, Height: 37},
				screenVisible: mbpVisible,
			},
			width:  312,
			height: 280,
			// midX = 1194, x = 1194 - 156 = 1038; topY = 945 - 6 = 939, y = 939 - 280 = 659
			wantX: 1038,
			wantY: 659,
			wantH: 280,
		},
		{
			name: "clamped cleanly with right edge margin when icon near far right",
			anchor: popoverAnchorInfo{
				hasTray:       true,
				trayRect:      screenRect{X: 1470, Y: 945, Width: 28, Height: 37},
				screenVisible: mbpVisible,
			},
			width:  312,
			height: 300,
			// maxX = 1512 - 312 - 8 = 1192
			wantX: 1192,
			wantY: 639,
			wantH: 300,
		},
		{
			name: "hidden behind notch falls back to top-right never top-left",
			anchor: popoverAnchorInfo{
				hasTray:       false,
				screenVisible: mbpVisible,
			},
			width:  312,
			height: 264,
			// top-right fallback: 1512 - 312 - 8 = 1192 (NOT 0!)
			wantX: 1192,
			wantY: 675,
			wantH: 264,
		},
		{
			name: "secondary display on the left with negative x coordinates",
			anchor: popoverAnchorInfo{
				hasTray:       true,
				trayRect:      screenRect{X: -400, Y: 1050, Width: 26, Height: 24},
				screenVisible: screenRect{X: -1920, Y: 0, Width: 1920, Height: 1050},
			},
			width:  312,
			height: 320,
			// midX = -387, x = -387 - 156 = -543; topY = 1050 - 6 = 1044, y = 724
			wantX: -543,
			wantY: 724,
			wantH: 320,
		},
		{
			name: "auto-hide menu bar revealed sits below visibleFrame maxY",
			anchor: popoverAnchorInfo{
				hasTray:       true,
				trayRect:      screenRect{X: 1120, Y: 949, Width: 28, Height: 33},
				screenVisible: screenRect{X: 0, Y: 63, Width: 1512, Height: 919}, // visTop = 982
			},
			width:  312,
			height: 256,
			// midX = 1134, x = 1134 - 156 = 978; topAnchor = min(982, 949) = 949;
			// topY = 943, y = 943 - 256 = 687
			wantX: 978,
			wantY: 687,
			wantH: 256,
		},
		{
			name: "clamps height on short display without clipping bottom edge",
			anchor: popoverAnchorInfo{
				hasTray:       true,
				trayRect:      screenRect{X: 900, Y: 420, Width: 26, Height: 24},
				screenVisible: screenRect{X: 0, Y: 40, Width: 1280, Height: 380},
			},
			width:  312,
			height: 500,
			// topY = 420 - 6 = 414; maxAvail = 414 - 40 - 8 = 366; y = 414 - 366 = 48
			wantX: 757,
			wantY: 48,
			wantH: 366,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := computePopoverRect(
				tc.anchor,
				tc.width,
				tc.height,
				popoverTrayGap,
				popoverScreenEdgeMargin,
			)
			if got.X != tc.wantX || got.Y != tc.wantY || got.Height != tc.wantH || got.Width != tc.width {
				t.Fatalf(
					"computePopoverRect() = %+v, want {X:%.0f Y:%.0f Width:%.0f Height:%.0f}",
					got,
					tc.wantX,
					tc.wantY,
					tc.width,
					tc.wantH,
				)
			}
		})
	}
}

func TestComputeResizedPopoverRectKeepsTopEdgePinned(t *testing.T) {
	vis := screenRect{X: 0, Y: 0, Width: 1512, Height: 945}
	anchor := popoverAnchorInfo{
		hasTray:       false,
		screenVisible: vis,
		windowFrame:   screenRect{X: 1192, Y: 675, Width: 312, Height: 264}, // topY = 939
	}

	got := computeResizedPopoverRect(
		anchor,
		312,
		380,
		popoverTrayGap,
		popoverScreenEdgeMargin,
		true,
	)
	if gotTop := got.Y + got.Height; gotTop != 939 {
		t.Fatalf("resized top edge = %.0f, want 939 (must grow downward from menubar)", gotTop)
	}
	if got.X != 1192 || got.Y != 559 || got.Height != 380 {
		t.Fatalf("unexpected resized rect: %+v", got)
	}
}

func TestParseResizeEventHeight(t *testing.T) {
	cases := []struct {
		name   string
		input  any
		want   int
		wantOK bool
	}{
		{name: "int", input: 320, want: 320, wantOK: true},
		{name: "float64", input: 320.2, want: 321, wantOK: true},
		{name: "slice", input: []any{float64(288)}, want: 288, wantOK: true},
		{name: "zero", input: 0, want: 0, wantOK: false},
		{name: "negative", input: -50, want: 0, wantOK: false},
		{name: "nan", input: math.NaN(), want: 0, wantOK: false},
		{name: "string", input: "300", want: 0, wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseResizeEventHeight(tc.input)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("parseResizeEventHeight(%v) = (%d, %v), want (%d, %v)", tc.input, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestIsStatusRectInMenuBarBand(t *testing.T) {
	mbpFrame := screenRect{X: 0, Y: 0, Width: 1512, Height: 982}

	tests := []struct {
		name   string
		tray   screenRect
		screen screenRect
		want   bool
	}{
		{
			name:   "standard macOS menu bar",
			tray:   screenRect{X: 1006, Y: 949, Width: 28, Height: 33},
			screen: mbpFrame,
			want:   true,
		},
		{
			name:   "notched 37pt menu bar",
			tray:   screenRect{X: 1180, Y: 945, Width: 28, Height: 37},
			screen: mbpFrame,
			want:   true,
		},
		{
			name:   "auto-hide menu bar hidden above top edge",
			tray:   screenRect{X: 1006, Y: 982, Width: 28, Height: 33},
			screen: mbpFrame,
			want:   false,
		},
		{
			name:   "off-screen left hidden behind manager",
			tray:   screenRect{X: -40, Y: 949, Width: 28, Height: 33},
			screen: mbpFrame,
			want:   false,
		},
		{
			name:   "window floating in middle of display",
			tray:   screenRect{X: 600, Y: 500, Width: 28, Height: 33},
			screen: mbpFrame,
			want:   false,
		},
		{
			name:   "secondary display on left with negative x",
			tray:   screenRect{X: -400, Y: 1056, Width: 26, Height: 24},
			screen: screenRect{X: -1920, Y: 0, Width: 1920, Height: 1080},
			want:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStatusRectInMenuBarBand(tc.tray, tc.screen); got != tc.want {
				t.Fatalf("isStatusRectInMenuBarBand(%+v, %+v) = %v, want %v", tc.tray, tc.screen, got, tc.want)
			}
		})
	}
}

func TestPopoverResizeWhileHiddenRecordsHeightWithoutPoisoningPosition(t *testing.T) {
	wailsApp := application.New(application.Options{Name: "popover-test"})
	win := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "popover",
		Width:  popoverWidth,
		Height: popoverDefaultHeight,
		Hidden: true,
	})
	p := newPopoverController(win, nil, nil)

	if p.hasContentHeight() {
		t.Fatal("expected hasContentHeight() to be false before first measurement")
	}

	p.ResizeHeight(318)

	if !p.hasContentHeight() {
		t.Fatal("expected hasContentHeight() to be true after ResizeHeight")
	}
	if got := p.currentDesiredHeight(); got != 318 {
		t.Fatalf("currentDesiredHeight() = %d, want 318", got)
	}

	p.mu.Lock()
	hasPos := p.hasAppliedPosition
	lastPos := p.lastPositionedAt
	appliedH := p.appliedHeight
	p.mu.Unlock()

	if hasPos || !lastPos.IsZero() || appliedH != 0 {
		t.Fatalf(
			"hidden ResizeHeight must not mutate applied position state: hasPos=%v lastPos=%v appliedH=%d",
			hasPos,
			lastPos,
			appliedH,
		)
	}

	// Verify clamping boundaries.
	p.ResizeHeight(50)
	if got := p.currentDesiredHeight(); got != popoverMinHeight {
		t.Fatalf("clamped min height = %d, want %d", got, popoverMinHeight)
	}
	p.ResizeHeight(9999)
	if got := p.currentDesiredHeight(); got != popoverMaxHeight {
		t.Fatalf("clamped max height = %d, want %d", got, popoverMaxHeight)
	}
}

func TestPopoverMarkContentReadyWakesStartupAndRespectsUserInteraction(t *testing.T) {
	wailsApp := application.New(application.Options{Name: "popover-ready-test"})
	win := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "popover",
		Width:  popoverWidth,
		Height: popoverDefaultHeight,
		Hidden: true,
	})
	p := newPopoverController(win, nil, nil)

	select {
	case <-p.contentReadyCh:
		t.Fatal("contentReadyCh must remain open before MarkContentReady")
	default:
	}

	p.MarkContentReady(244)

	select {
	case <-p.contentReadyCh:
	default:
		t.Fatal("expected contentReadyCh to close immediately on MarkContentReady")
	}
	if got := p.currentDesiredHeight(); got != 244 {
		t.Fatalf("currentDesiredHeight() = %d, want 244", got)
	}

	// Second call must be a safe idempotent no-op (no double-close panic).
	p.MarkContentReady(0)

	// User interaction marks the controller so startup auto-show stands down.
	if p.userInteracted() {
		t.Fatal("expected userInteracted() to be false initially")
	}
	p.markUserInteracted()
	if !p.userInteracted() {
		t.Fatal("expected userInteracted() to be true after user action")
	}
}

func TestPopoverShowThenWaitsForColdStartContentAndHonorsCancel(t *testing.T) {
	wailsApp := application.New(application.Options{Name: "popover-deferred-show-test"})
	win := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "popover",
		Width:  popoverWidth,
		Height: popoverDefaultHeight,
		Hidden: true,
	})

	t.Run("defers reveal until MarkContentReady then runs callback", func(t *testing.T) {
		p := newPopoverController(win, nil, nil)
		var shown atomic.Int32
		afterDone := make(chan struct{}, 1)
		p.showHook = func() {
			shown.Add(1)
		}

		p.ShowThen(func() {
			afterDone <- struct{}{}
		})

		if !p.userInteracted() {
			t.Fatal("ShowThen must mark user interaction so startup auto-show stands down")
		}
		if shown.Load() != 0 {
			t.Fatal("ShowThen must not reveal an unrendered window before MarkContentReady")
		}

		p.MarkContentReady(260)

		select {
		case <-afterDone:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for deferred ShowThen callback after MarkContentReady")
		}
		if got := shown.Load(); got != 1 {
			t.Fatalf("show count = %d, want 1", got)
		}

		// Subsequent ShowThen after content is ready runs synchronously.
		syncCalled := false
		p.ShowThen(func() {
			syncCalled = true
		})
		if !syncCalled || shown.Load() != 2 {
			t.Fatalf("expected synchronous reveal once ready: syncCalled=%v shows=%d", syncCalled, shown.Load())
		}
	})

	t.Run("Hide cancels pending cold-start reveal", func(t *testing.T) {
		p := newPopoverController(win, nil, nil)
		var shown atomic.Int32
		var afterCount atomic.Int32
		p.showHook = func() {
			shown.Add(1)
		}

		p.ShowThen(func() {
			afterCount.Add(1)
		})
		// Second Toggle/Hide while waiting cancels the pending show.
		p.Hide()
		p.MarkContentReady(240)

		// Give the waiting goroutine a moment to exit.
		time.Sleep(40 * time.Millisecond)
		if shown.Load() != 0 || afterCount.Load() != 0 {
			t.Fatalf("cancelled ShowThen must not reveal: shown=%d after=%d", shown.Load(), afterCount.Load())
		}
	})
}
