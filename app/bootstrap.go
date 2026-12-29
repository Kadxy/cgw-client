package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"

	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

const bootstrapScriptTagID = "cgw-bootstrap"

type bootstrapPayload struct {
	Platform string               `json:"platform"`
	Snapshot *cgwruntime.Snapshot `json:"snapshot,omitempty"`
}

// snapshotCache holds the latest runtime snapshot in memory so the embedded
// index.html can be hydrated synchronously on first WebView navigation without
// waiting for an extra frontend-to-Go RPC roundtrip.
type snapshotCache struct {
	mu       sync.RWMutex
	snapshot cgwruntime.Snapshot
	hasValue bool
}

func (c *snapshotCache) Store(snap cgwruntime.Snapshot) {
	c.mu.Lock()
	c.snapshot = snap
	c.hasValue = true
	c.mu.Unlock()
}

func (c *snapshotCache) Load() (cgwruntime.Snapshot, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snapshot, c.hasValue
}

func platformName(goos string) string {
	switch goos {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return "linux"
	}
}

// injectBootstrapHTML adds data-platform to the opening <html> element and embeds
// a safe application/json bootstrap payload right before </head> so CSS platform
// tokens and initial React state are available before the very first frame paints.
func injectBootstrapHTML(
	baseHTML []byte,
	platform string,
	snap *cgwruntime.Snapshot,
) []byte {
	html := string(baseHTML)

	if platform != "" && !strings.Contains(html, "data-platform=") {
		if idx := strings.Index(html, "<html"); idx >= 0 {
			attr := ` data-platform="` + platform + `"`
			html = html[:idx+5] + attr + html[idx+5:]
		}
	}

	payload := bootstrapPayload{
		Platform: platform,
		Snapshot: snap,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return []byte(html)
	}
	// Prevent any string content containing "</script>" from closing the JSON script element.
	safeJSON := bytes.ReplaceAll(encoded, []byte("</"), []byte(`<\/`))
	scriptTag := `<script id="` + bootstrapScriptTagID + `" type="application/json">` +
		string(safeJSON) + `</script>`

	if headEnd := strings.Index(html, "</head>"); headEnd >= 0 {
		html = html[:headEnd] + "    " + scriptTag + "\n  " + html[headEnd:]
	} else {
		html += scriptTag
	}
	return []byte(html)
}

func newBootstrapMiddleware(
	assetsFS fs.FS,
	platform string,
	loadSnap func() (cgwruntime.Snapshot, bool),
) application.Middleware {
	baseHTML, readErr := fs.ReadFile(assetsFS, "index.html")
	devServerURL := strings.TrimSpace(os.Getenv("FRONTEND_DEVSERVER_URL"))

	return func(next http.Handler) http.Handler {
		if readErr != nil || len(baseHTML) == 0 || devServerURL != "" {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
				(r.URL.Path != "" && r.URL.Path != "/" && r.URL.Path != "/index.html") {
				next.ServeHTTP(w, r)
				return
			}

			var snapPtr *cgwruntime.Snapshot
			if loadSnap != nil {
				if snap, ok := loadSnap(); ok {
					snapCopy := snap
					snapPtr = &snapCopy
				}
			}

			rendered := injectBootstrapHTML(baseHTML, platform, snapPtr)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodHead {
				return
			}
			_, _ = w.Write(rendered)
		})
	}
}
