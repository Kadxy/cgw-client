//go:build !darwin

package main

import "time"

func (p *popoverController) setupPlatformHooks() {}

func (p *popoverController) ensureConfigured() {}

func (p *popoverController) isAnchorReady() bool {
	return p.window != nil && p.window.NativeWindow() != nil
}

func (p *popoverController) positionOnly() {
	if p.systray == nil || p.window == nil {
		return
	}
	if err := p.systray.PositionWindow(p.window, popoverTrayGap); err == nil {
		p.mu.Lock()
		p.hasAppliedPosition = true
		p.lastPositionedAt = time.Now()
		p.mu.Unlock()
	}
}

func (p *popoverController) positionAndShow() {
	if p.window == nil {
		return
	}
	h := p.currentDesiredHeight()
	p.window.SetSize(popoverWidth, h)
	p.positionOnly()
	p.mu.Lock()
	p.appliedHeight = h
	p.mu.Unlock()
	p.window.Show().Focus()
}

func (p *popoverController) applyResize(height int) {
	if p.window == nil || !p.window.IsVisible() {
		return
	}
	p.window.SetSize(popoverWidth, height)
	p.positionOnly()
	p.mu.Lock()
	p.appliedHeight = height
	p.mu.Unlock()
}
