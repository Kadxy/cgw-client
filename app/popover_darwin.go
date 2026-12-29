//go:build darwin && !ios

package main

/*
#cgo CFLAGS: -mmacosx-version-min=11.0 -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework QuartzCore -framework WebKit

#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <WebKit/WebKit.h>
#include <stdbool.h>

typedef struct {
	bool   hasTray;
	double trayX;
	double trayY;
	double trayW;
	double trayH;
	double visX;
	double visY;
	double visW;
	double visH;
	double winX;
	double winY;
	double winW;
	double winH;
} CGWAnchorInfo;

static NSScreen *cgwScreenForPoint(NSPoint pt) {
	for (NSScreen *s in [NSScreen screens]) {
		if (NSPointInRect(pt, s.frame)) {
			return s;
		}
	}
	return nil;
}

static bool cgwIsValidStatusWindow(NSWindow *candidate, NSWindow *popoverWin, NSScreen **outScreen) {
	if (candidate == nil || candidate == popoverWin) {
		return false;
	}
	if (![candidate isVisible]) {
		return false;
	}
	if ([candidate level] != NSStatusWindowLevel) {
		return false;
	}
	NSRect f = [candidate frame];
	if (f.size.width < 8.0 || f.size.height <= 0.0 || f.size.height > 64.0) {
		return false;
	}
	NSPoint mid = NSMakePoint(NSMidX(f), NSMidY(f));
	NSScreen *scr = [candidate screen];
	if (scr == nil) {
		scr = cgwScreenForPoint(mid);
	}
	if (scr == nil) {
		return false;
	}
	NSRect sf = [scr frame];
	// Must sit inside the horizontal bounds of its screen and within the top menu bar band.
	// Validate against screen.frame.maxY (not visibleFrame.maxY) so auto-hidden and fullscreen
	// menu bars (where visibleFrame.maxY == frame.maxY) are accepted when revealed and rejected
	// when slid off-screen above the top edge.
	if (f.origin.x < sf.origin.x - 1.0 || (f.origin.x + f.size.width) > (sf.origin.x + sf.size.width + 2.0)) {
		return false;
	}
	double screenTop = sf.origin.y + sf.size.height;
	if (f.origin.y < (screenTop - 80.0) || f.origin.y >= (screenTop - 4.0)) {
		return false;
	}
	if ((f.origin.y + f.size.height) > (screenTop + 4.0)) {
		return false;
	}
	if (outScreen != NULL) {
		*outScreen = scr;
	}
	return true;
}

static void cgwSyncContentSubviews(NSWindow *win) {
	NSView *cv = [win contentView];
	if (cv == nil) {
		return;
	}
	NSRect bounds = [cv bounds];
	for (NSView *sub in [cv subviews]) {
		if (!NSEqualRects([sub frame], bounds)) {
			[sub setFrame:bounds];
		}
		[sub setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
	}
}

static WKWebView *cgwFindWebView(NSView *root) {
	if (root == nil) {
		return nil;
	}
	for (NSView *sub in [root subviews]) {
		if ([sub isKindOfClass:[WKWebView class]]) {
			return (WKWebView *)sub;
		}
		WKWebView *nested = cgwFindWebView(sub);
		if (nested != nil) {
			return nested;
		}
	}
	return nil;
}

static bool cgwConfigurePopoverWindow(void *nsWindowPtr, double cornerRadius) {
	if (nsWindowPtr == NULL) {
		return false;
	}
	NSWindow *win = (NSWindow *)nsWindowPtr;
	[win setOpaque:NO];
	[win setBackgroundColor:[NSColor clearColor]];
	[win setMovable:NO];
	[win setMovableByWindowBackground:NO];
	[win setLevel:NSPopUpMenuWindowLevel];
	[win setHasShadow:YES];
	[win setHidesOnDeactivate:NO];

	bool foundEffectView = false;
	bool foundWebView = false;
	NSView *cv = [win contentView];
	if (cv != nil) {
		[cv setWantsLayer:YES];
		cv.layer.cornerRadius = cornerRadius;
		cv.layer.masksToBounds = YES;
		if (@available(macOS 10.15, *)) {
			cv.layer.cornerCurve = kCACornerCurveContinuous;
		}

		for (NSView *sub in [cv subviews]) {
			if ([sub isKindOfClass:[NSVisualEffectView class]]) {
				NSVisualEffectView *ev = (NSVisualEffectView *)sub;
				ev.material = NSVisualEffectMaterialPopover;
				ev.blendingMode = NSVisualEffectBlendingModeBehindWindow;
				ev.state = NSVisualEffectStateActive;
				[ev setWantsLayer:YES];
				ev.layer.cornerRadius = cornerRadius;
				ev.layer.masksToBounds = YES;
				if (@available(macOS 10.15, *)) {
					ev.layer.cornerCurve = kCACornerCurveContinuous;
				}
				foundEffectView = true;
			}
		}

		WKWebView *wv = cgwFindWebView(cv);
		if (wv != nil) {
			@try {
				[wv setValue:@NO forKey:@"drawsBackground"];
			} @catch (NSException *ignored) {
				(void)ignored;
			}
			if (@available(macOS 12.0, *)) {
				wv.underPageBackgroundColor = [NSColor clearColor];
			}
			foundWebView = true;
		}

		cgwSyncContentSubviews(win);
		[win invalidateShadow];
	}
	return foundWebView && foundEffectView;
}

static void cgwFocusPopoverWebView(void *nsWindowPtr) {
	if (nsWindowPtr == NULL) {
		return;
	}
	NSWindow *win = (NSWindow *)nsWindowPtr;
	NSView *cv = [win contentView];
	if (cv == nil) {
		return;
	}
	NSView *target = cgwFindWebView(cv);
	if (target == nil) {
		target = [[cv subviews] lastObject];
	}
	if (target != nil && [win firstResponder] != target) {
		[win makeFirstResponder:target];
	}
}

static void cgwQueryPopoverAnchor(void *nsWindowPtr, CGWAnchorInfo *out) {
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(CGWAnchorInfo));

	NSWindow *popoverWin = (NSWindow *)nsWindowPtr;
	if (popoverWin != nil) {
		NSRect wf = [popoverWin frame];
		out->winX = wf.origin.x;
		out->winY = wf.origin.y;
		out->winW = wf.size.width;
		out->winH = wf.size.height;
	}

	NSWindow *bestStatus = nil;
	NSScreen *bestScreen = nil;

	// 1. Prefer the exact status bar window from the current click event when available.
	NSEvent *ev = [NSApp currentEvent];
	if (ev != nil && ev.window != nil) {
		NSScreen *evScreen = nil;
		if (cgwIsValidStatusWindow(ev.window, popoverWin, &evScreen)) {
			bestStatus = ev.window;
			bestScreen = evScreen;
		}
	}

	// 2. Otherwise inspect our app's visible NSStatusWindowLevel windows, preferring
	//    the screen under the cursor, then mainScreen.
	if (bestStatus == nil) {
		NSPoint mouseLoc = [NSEvent mouseLocation];
		NSScreen *mouseScreen = cgwScreenForPoint(mouseLoc);
		NSScreen *mainScreen = [NSScreen mainScreen];

		for (NSWindow *candidate in [NSApp windows]) {
			NSScreen *scr = nil;
			if (!cgwIsValidStatusWindow(candidate, popoverWin, &scr)) {
				continue;
			}
			if (mouseScreen != nil && scr == mouseScreen) {
				bestStatus = candidate;
				bestScreen = scr;
				break;
			}
			if (bestStatus == nil || (mainScreen != nil && scr == mainScreen)) {
				bestStatus = candidate;
				bestScreen = scr;
			}
		}
	}

	if (bestStatus != nil && bestScreen != nil) {
		NSRect tf = [bestStatus frame];
		out->hasTray = true;
		out->trayX = tf.origin.x;
		out->trayY = tf.origin.y;
		out->trayW = tf.size.width;
		out->trayH = tf.size.height;
	} else {
		// Fallback to the screen containing the pointer (or primary screen) for top-right placement.
		bestScreen = cgwScreenForPoint([NSEvent mouseLocation]);
		if (bestScreen == nil) {
			bestScreen = [NSScreen mainScreen];
		}
		if (bestScreen == nil) {
			bestScreen = [[NSScreen screens] firstObject];
		}
	}

	if (bestScreen != nil) {
		NSRect vf = [bestScreen visibleFrame];
		out->visX = vf.origin.x;
		out->visY = vf.origin.y;
		out->visW = vf.size.width;
		out->visH = vf.size.height;
	}
}

static void cgwSetPopoverFrame(void *nsWindowPtr, double x, double y, double w, double h) {
	if (nsWindowPtr == NULL) {
		return;
	}
	NSWindow *win = (NSWindow *)nsWindowPtr;
	[win setLevel:NSPopUpMenuWindowLevel];
	[win setFrame:NSMakeRect(x, y, w, h) display:YES animate:NO];
	cgwSyncContentSubviews(win);
	[win invalidateShadow];
}
*/
import "C"
import (
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

func (p *popoverController) setupPlatformHooks() {
	if p == nil || p.window == nil {
		return
	}
	p.window.OnWindowEvent(events.Mac.WebViewDidFinishNavigation, func(_ *application.WindowEvent) {
		p.ensureConfigured()
	})
	p.window.OnWindowEvent(events.Common.WindowRuntimeReady, func(_ *application.WindowEvent) {
		p.ensureConfigured()
	})
}

func (p *popoverController) ensureConfigured() {
	nativeWin := p.window.NativeWindow()
	if nativeWin == nil {
		return
	}

	p.mu.Lock()
	if p.isConfigured {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()

	var configured bool
	application.InvokeSync(func() {
		configured = bool(C.cgwConfigurePopoverWindow(nativeWin, C.double(popoverCornerRadius)))
	})
	if configured {
		p.mu.Lock()
		p.isConfigured = true
		p.mu.Unlock()
	}
}

func (p *popoverController) isAnchorReady() bool {
	nativeWin := p.window.NativeWindow()
	if nativeWin == nil {
		return false
	}
	info := queryDarwinAnchor(nativeWin)
	return info.hasTray && info.trayRect.Width > 0 && info.screenVisible.Width > 0
}

func (p *popoverController) positionOnly() {
	nativeWin := p.window.NativeWindow()
	if nativeWin == nil {
		return
	}
	desiredHeight := float64(p.currentDesiredHeight())
	application.InvokeSync(func() {
		info := readDarwinAnchorOnMainThread(nativeWin)
		target := computePopoverRect(
			info,
			float64(popoverWidth),
			desiredHeight,
			float64(popoverTrayGap),
			float64(popoverScreenEdgeMargin),
		)
		C.cgwSetPopoverFrame(
			nativeWin,
			C.double(target.X),
			C.double(target.Y),
			C.double(target.Width),
			C.double(target.Height),
		)
	})
	p.mu.Lock()
	p.hasAppliedPosition = true
	p.appliedHeight = int(desiredHeight)
	p.lastPositionedAt = time.Now()
	p.mu.Unlock()
}

func (p *popoverController) positionAndShow() {
	p.positionOnly()
	p.window.Show().Focus()
	if nativeWin := p.window.NativeWindow(); nativeWin != nil {
		application.InvokeSync(func() {
			C.cgwFocusPopoverWebView(nativeWin)
		})
	}
}

func (p *popoverController) applyResize(height int) {
	nativeWin := p.window.NativeWindow()
	if nativeWin == nil || !p.window.IsVisible() {
		return
	}
	p.mu.Lock()
	hasPos := p.hasAppliedPosition
	p.mu.Unlock()

	application.InvokeSync(func() {
		info := readDarwinAnchorOnMainThread(nativeWin)
		target := computeResizedPopoverRect(
			info,
			float64(popoverWidth),
			float64(height),
			float64(popoverTrayGap),
			float64(popoverScreenEdgeMargin),
			hasPos,
		)
		C.cgwSetPopoverFrame(
			nativeWin,
			C.double(target.X),
			C.double(target.Y),
			C.double(target.Width),
			C.double(target.Height),
		)
	})

	p.mu.Lock()
	p.hasAppliedPosition = true
	p.appliedHeight = height
	p.lastPositionedAt = time.Now()
	p.mu.Unlock()
}

func queryDarwinAnchor(nativeWin unsafe.Pointer) popoverAnchorInfo {
	var info popoverAnchorInfo
	application.InvokeSync(func() {
		info = readDarwinAnchorOnMainThread(nativeWin)
	})
	return info
}

func readDarwinAnchorOnMainThread(nativeWin unsafe.Pointer) popoverAnchorInfo {
	var raw C.CGWAnchorInfo
	C.cgwQueryPopoverAnchor(nativeWin, &raw)
	return popoverAnchorInfo{
		hasTray: bool(raw.hasTray),
		trayRect: screenRect{
			X:      float64(raw.trayX),
			Y:      float64(raw.trayY),
			Width:  float64(raw.trayW),
			Height: float64(raw.trayH),
		},
		screenVisible: screenRect{
			X:      float64(raw.visX),
			Y:      float64(raw.visY),
			Width:  float64(raw.visW),
			Height: float64(raw.visH),
		},
		windowFrame: screenRect{
			X:      float64(raw.winX),
			Y:      float64(raw.winY),
			Width:  float64(raw.winW),
			Height: float64(raw.winH),
		},
	}
}
