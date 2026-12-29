package main

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

const (
	popoverWidth                  = 296
	popoverMinHeight              = 96
	popoverDefaultHeight          = 180
	popoverMaxHeight              = 540
	popoverCornerRadius           = 12
	popoverTrayGap                = 6
	popoverScreenEdgeMargin       = 8
	popoverToggleDebounce         = 180 * time.Millisecond
	popoverStartupWaitMax         = 4500 * time.Millisecond
	popoverManualReadyWaitMax     = 2500 * time.Millisecond
	popoverAnchorWaitAfterContent = 350 * time.Millisecond
	popoverStartupPollStep        = 20 * time.Millisecond
	readyEventName                = "cgw:ready"
	resizeEventName               = "cgw:resize"
	hideEventName                 = "cgw:hide"
)

type screenRect struct {
	X      float64
	Y      float64
	Width  float64
	Height float64
}

type popoverAnchorInfo struct {
	hasTray       bool
	trayRect      screenRect
	screenVisible screenRect
	windowFrame   screenRect
}

// popoverController owns positioning, toggling, dynamic resizing, and focus-loss
// debouncing for the menubar/tray popover window so it always anchors cleanly
// beneath the status bar icon (and never appears orphaned at top-left 0,0).
type popoverController struct {
	window  *application.WebviewWindow
	systray *application.SystemTray
	logger  *slog.Logger

	mu                 sync.Mutex
	desiredHeight      int
	appliedHeight      int
	hasMeasuredHeight  bool
	hasUserInteracted  bool
	isPendingShow      bool
	pendingShowSeq     uint64
	lastLostFocusAt    time.Time
	lastPositionedAt   time.Time
	hasAppliedPosition bool
	isConfigured       bool

	contentReadyOnce sync.Once
	contentReadyCh   chan struct{}
	showHook         func()
}

func newPopoverController(
	window *application.WebviewWindow,
	systray *application.SystemTray,
	logger *slog.Logger,
) *popoverController {
	if logger == nil {
		logger = slog.Default()
	}
	return &popoverController{
		window:         window,
		systray:        systray,
		logger:         logger,
		desiredHeight:  popoverDefaultHeight,
		contentReadyCh: make(chan struct{}),
	}
}

// NoteLostFocus records when the popover was dismissed by focus loss so clicking
// the menubar icon to close it does not immediately bounce it back open.
func (p *popoverController) NoteLostFocus() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.lastLostFocusAt = time.Now()
	p.mu.Unlock()
}

// Toggle shows the popover anchored beneath the tray icon, or hides it if visible.
func (p *popoverController) Toggle() {
	if p == nil || p.window == nil {
		return
	}

	p.markUserInteracted()

	p.mu.Lock()
	pending := p.isPendingShow
	p.mu.Unlock()
	if pending || p.window.IsVisible() {
		p.Hide()
		return
	}

	p.mu.Lock()
	recentlyLostFocus := !p.lastLostFocusAt.IsZero() &&
		time.Since(p.lastLostFocusAt) < popoverToggleDebounce
	p.mu.Unlock()
	if recentlyLostFocus {
		return
	}

	p.Show()
}

// Hide dismisses the popover window cleanly and cancels any queued cold-start reveal.
func (p *popoverController) Hide() {
	if p == nil || p.window == nil {
		return
	}
	p.mu.Lock()
	p.hasUserInteracted = true
	p.isPendingShow = false
	p.pendingShowSeq++
	p.mu.Unlock()
	p.window.Hide()
}

// Show positions the popover beneath the tray icon and brings it to front with focus.
func (p *popoverController) Show() {
	p.ShowThen(nil)
}

// ShowThen reveals the popover and runs afterShow once the WebView has finished its
// initial cold-start paint. When the WebView is already ready, it runs synchronously
// without delay; during cold start, it defers reveal briefly on contentReadyCh so a
// quick tray click or tray-menu action never flashes an unrendered blank window.
func (p *popoverController) ShowThen(afterShow func()) {
	if p == nil || p.window == nil {
		return
	}

	p.mu.Lock()
	p.hasUserInteracted = true
	ready := p.hasMeasuredHeight
	p.pendingShowSeq++
	seq := p.pendingShowSeq
	p.isPendingShow = !ready
	p.mu.Unlock()

	if ready {
		p.showInternal()
		if afterShow != nil {
			afterShow()
		}
		return
	}

	go p.waitAndShow(seq, afterShow)
}

func (p *popoverController) waitAndShow(seq uint64, afterShow func()) {
	p.ensureConfigured()

	timer := time.NewTimer(popoverManualReadyWaitMax)
	defer timer.Stop()

	select {
	case <-p.contentReadyCh:
	case <-timer.C:
	}

	p.mu.Lock()
	if !p.isPendingShow || p.pendingShowSeq != seq {
		p.mu.Unlock()
		return
	}
	p.isPendingShow = false
	p.mu.Unlock()

	p.showInternal()
	if afterShow != nil {
		afterShow()
	}
}

func (p *popoverController) showInternal() {
	if p.showHook != nil {
		p.showHook()
		return
	}
	p.ensureConfigured()
	p.positionAndShow()
}

func (p *popoverController) markUserInteracted() {
	p.mu.Lock()
	p.hasUserInteracted = true
	p.mu.Unlock()
}

func (p *popoverController) userInteracted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hasUserInteracted
}

// EnsurePositioned anchors the popover beneath the tray icon without forcing visibility,
// preventing stray reopen events from displaying the window at (0, 0).
func (p *popoverController) EnsurePositioned() {
	if p == nil || p.window == nil {
		return
	}
	p.mu.Lock()
	isFresh := p.hasAppliedPosition &&
		!p.lastPositionedAt.IsZero() &&
		time.Since(p.lastPositionedAt) < 250*time.Millisecond
	p.mu.Unlock()
	if isFresh {
		return
	}
	p.ensureConfigured()
	p.positionOnly()
}

// ShowWhenReady configures the native popover surface early and waits until the
// WebView has rendered real content and measured its natural height (woken immediately
// via MarkContentReady) before revealing the popover beneath the menubar icon.
// This eliminates the cold-launch blank white WebView flash while bounding startup wait
// when the tray icon is hidden behind a display notch.
func (p *popoverController) ShowWhenReady(ctx context.Context) {
	if p == nil || p.window == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	deadline := time.Now().Add(popoverStartupWaitMax)
	var contentReadyAt time.Time
	ticker := time.NewTicker(popoverStartupPollStep)
	defer ticker.Stop()

	for {
		if p.userInteracted() {
			return
		}
		p.ensureConfigured()

		now := time.Now()
		contentReady := p.hasContentHeight()
		if contentReady && contentReadyAt.IsZero() {
			contentReadyAt = now
		}

		anchorReady := p.isAnchorReady()
		anchorTimedOut := contentReady &&
			!contentReadyAt.IsZero() &&
			now.Sub(contentReadyAt) >= popoverAnchorWaitAfterContent

		if (contentReady && (anchorReady || anchorTimedOut)) || now.After(deadline) {
			if p.userInteracted() {
				return
			}
			p.showInternal()
			return
		}

		// Only wait on contentReadyCh while it is still open; once closed, poll on ticker
		// for at most popoverAnchorWaitAfterContent until anchorReady becomes true.
		var readyWait <-chan struct{}
		if !contentReady {
			readyWait = p.contentReadyCh
		}
		select {
		case <-ctx.Done():
			return
		case <-readyWait:
		case <-ticker.C:
		}
	}
}

// MarkContentReady records that the frontend has rendered its initial UI and measured
// its natural height, immediately waking ShowWhenReady and resizing if already visible.
func (p *popoverController) MarkContentReady(rawHeight int) {
	if p == nil || p.window == nil {
		return
	}
	if rawHeight > 0 {
		p.ResizeHeight(rawHeight)
		return
	}
	p.mu.Lock()
	p.hasMeasuredHeight = true
	p.mu.Unlock()
	p.signalContentReady()
}

// ResizeHeight adjusts the popover height to fit rendered content while keeping the
// top edge anchored beneath the menubar icon. Hidden windows record the height
// without mutating native position state until Show() runs.
func (p *popoverController) ResizeHeight(rawHeight int) {
	if p == nil || p.window == nil {
		return
	}
	clamped := clampPopoverHeight(rawHeight)

	p.mu.Lock()
	p.desiredHeight = clamped
	p.hasMeasuredHeight = true
	alreadyApplied := p.hasAppliedPosition && p.appliedHeight == clamped
	p.mu.Unlock()

	p.signalContentReady()

	if !p.window.IsVisible() || alreadyApplied {
		return
	}

	p.applyResize(clamped)
}

func (p *popoverController) signalContentReady() {
	p.contentReadyOnce.Do(func() {
		if p.contentReadyCh != nil {
			close(p.contentReadyCh)
		}
	})
}

func (p *popoverController) hasContentHeight() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hasMeasuredHeight
}

// isStatusRectInMenuBarBand validates that a macOS NSStatusBarWindow frame sits
// horizontally within its screen and vertically inside the top menu bar band —
// supporting standard, notched, auto-hidden (when revealed), and fullscreen menu
// bars while rejecting off-screen or Bartender-hidden status windows.
func isStatusRectInMenuBarBand(tray screenRect, screenFrame screenRect) bool {
	if screenFrame.Width <= 0 || screenFrame.Height <= 0 {
		return false
	}
	if tray.Width < 8.0 || tray.Height <= 0.0 || tray.Height > 64.0 {
		return false
	}
	if tray.X < screenFrame.X-1.0 ||
		(tray.X+tray.Width) > (screenFrame.X+screenFrame.Width+2.0) {
		return false
	}
	screenTop := screenFrame.Y + screenFrame.Height
	if tray.Y < screenTop-80.0 || tray.Y >= screenTop-4.0 {
		return false
	}
	if (tray.Y + tray.Height) > screenTop+4.0 {
		return false
	}
	return true
}

func (p *popoverController) currentDesiredHeight() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return clampPopoverHeight(p.desiredHeight)
}

func clampPopoverHeight(h int) int {
	if h < popoverMinHeight {
		return popoverMinHeight
	}
	if h > popoverMaxHeight {
		return popoverMaxHeight
	}
	return h
}

// computePopoverRect calculates the AppKit bottom-left-origin target frame for a
// menubar popover of (width, desiredHeight). When hasTray is false (for example,
// when a status item is clipped behind a MacBook Pro notch), it anchors cleanly
// to the top-right beneath the menu bar rather than top-left (0, 0).
func computePopoverRect(
	anchor popoverAnchorInfo,
	width float64,
	desiredHeight float64,
	gap float64,
	edgeMargin float64,
) screenRect {
	vis := anchor.screenVisible
	if vis.Width <= 0 || vis.Height <= 0 {
		return screenRect{
			X:      edgeMargin,
			Y:      edgeMargin,
			Width:  width,
			Height: desiredHeight,
		}
	}

	visTop := vis.Y + vis.Height
	topAnchor := visTop
	if anchor.hasTray && anchor.trayRect.Width > 0 && anchor.trayRect.Height > 0 {
		// On notched displays the status bar window can sit slightly above or flush
		// with visibleFrame.maxY; anchor to the lower of the two so the popover never
		// overlaps the menu bar.
		if anchor.trayRect.Y < topAnchor && anchor.trayRect.Y > vis.Y {
			topAnchor = anchor.trayRect.Y
		}
	}

	topY := topAnchor - gap
	maxAvailHeight := topY - vis.Y - edgeMargin
	height := desiredHeight
	if maxAvailHeight > 0 && height > maxAvailHeight {
		height = math.Max(math.Min(float64(popoverMinHeight), maxAvailHeight), maxAvailHeight)
	}

	var x float64
	if anchor.hasTray && anchor.trayRect.Width > 0 {
		x = anchor.trayRect.X + (anchor.trayRect.Width-width)/2.0
	} else {
		// Safe top-right fallback under the status bar area — NEVER top-left.
		x = vis.X + vis.Width - width - edgeMargin
	}

	minX := vis.X + edgeMargin
	maxX := vis.X + vis.Width - width - edgeMargin
	if maxX < minX {
		x = vis.X
	} else {
		if x < minX {
			x = minX
		}
		if x > maxX {
			x = maxX
		}
	}

	y := topY - height
	if y < vis.Y+edgeMargin {
		y = vis.Y + edgeMargin
	}

	return screenRect{
		X:      math.Round(x),
		Y:      math.Round(y),
		Width:  math.Round(width),
		Height: math.Round(height),
	}
}

// computeResizedPopoverRect preserves the top edge when resizing an already-positioned
// popover without a live tray anchor, or re-anchors directly beneath the tray icon when available.
func computeResizedPopoverRect(
	anchor popoverAnchorInfo,
	width float64,
	desiredHeight float64,
	gap float64,
	edgeMargin float64,
	hasExistingFrame bool,
) screenRect {
	if anchor.hasTray && anchor.trayRect.Width > 0 {
		return computePopoverRect(
			anchor,
			width,
			desiredHeight,
			gap,
			edgeMargin,
		)
	}
	if !hasExistingFrame || anchor.windowFrame.Width <= 0 || anchor.windowFrame.Height <= 0 {
		return computePopoverRect(
			anchor,
			width,
			desiredHeight,
			gap,
			edgeMargin,
		)
	}

	vis := anchor.screenVisible
	topY := anchor.windowFrame.Y + anchor.windowFrame.Height
	if vis.Height > 0 {
		maxTop := vis.Y + vis.Height - gap
		if topY > maxTop || topY <= vis.Y {
			topY = maxTop
		}
	}

	height := desiredHeight
	if vis.Height > 0 {
		maxAvail := topY - vis.Y - edgeMargin
		if maxAvail > 0 && height > maxAvail {
			height = maxAvail
		}
	}

	x := anchor.windowFrame.X
	if vis.Width > 0 {
		minX := vis.X + edgeMargin
		maxX := vis.X + vis.Width - width - edgeMargin
		if maxX < minX {
			x = vis.X
		} else {
			if x < minX {
				x = minX
			}
			if x > maxX {
				x = maxX
			}
		}
	}

	y := topY - height
	if vis.Height > 0 && y < vis.Y+edgeMargin {
		y = vis.Y + edgeMargin
	}

	return screenRect{
		X:      math.Round(x),
		Y:      math.Round(y),
		Width:  math.Round(width),
		Height: math.Round(height),
	}
}

func parseResizeEventHeight(data any) (int, bool) {
	switch v := data.(type) {
	case int:
		if v <= 0 {
			return 0, false
		}
		return v, true
	case int64:
		if v <= 0 {
			return 0, false
		}
		return int(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return 0, false
		}
		return int(math.Ceil(v)), true
	case []any:
		if len(v) > 0 {
			return parseResizeEventHeight(v[0])
		}
	}
	return 0, false
}
