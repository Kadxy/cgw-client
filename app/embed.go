package main

import (
	"embed"
	"fmt"
	"io/fs"
)

//go:embed all:frontend/dist
var embeddedFrontend embed.FS

//go:embed assets/app-icon.png
var appIconPNG []byte

//go:embed assets/tray-connected-44.png
var trayConnectedTemplatePNG []byte

//go:embed assets/tray-disconnected-44.png
var trayDisconnectedTemplatePNG []byte

//go:embed assets/tray-connected-32.png
var trayConnectedLightPNG []byte

//go:embed assets/tray-disconnected-32.png
var trayDisconnectedLightPNG []byte

//go:embed assets/tray-connected-dark-32.png
var trayConnectedDarkPNG []byte

//go:embed assets/tray-disconnected-dark-32.png
var trayDisconnectedDarkPNG []byte

func frontendFS() (fs.FS, error) {
	sub, err := fs.Sub(embeddedFrontend, "frontend/dist")
	if err != nil {
		return nil, fmt.Errorf("app: open embedded frontend dist: %w", err)
	}
	return sub, nil
}

func trayIcons(isConnected bool) (template []byte, light []byte, dark []byte) {
	if isConnected {
		return trayConnectedTemplatePNG, trayConnectedLightPNG, trayConnectedDarkPNG
	}
	return trayDisconnectedTemplatePNG, trayDisconnectedLightPNG, trayDisconnectedDarkPNG
}
