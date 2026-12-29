package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

func TestInjectBootstrapHTMLAndEscaping(t *testing.T) {
	base := []byte(`<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="UTF-8" />
    <title>CGW Desktop</title>
  </head>
  <body><div id="root"></div></body>
</html>`)

	snap := cgwruntime.Snapshot{
		IsConnected:     true,
		HasProfile:      true,
		ActiveProfileID: "profile_aabbccddeeff",
		LastError:       `unexpected </script><img src=x>`,
		Profiles: []cgwruntime.ProfileSummary{
			{
				ID:            "profile_aabbccddeeff",
				PlanType:      "claude_max",
				RateLimitTier: "default_claude_max_5x",
			},
		},
	}

	out := string(injectBootstrapHTML(base, "macos", &snap))
	if !strings.Contains(out, `<html data-platform="macos" lang="zh-CN">`) {
		t.Fatalf("missing data-platform attribute in output:\n%s", out)
	}
	if strings.Contains(out, `</script><img`) {
		t.Fatalf("unescaped </script> sequence leaked into HTML:\n%s", out)
	}

	startMarker := `<script id="cgw-bootstrap" type="application/json">`
	start := strings.Index(out, startMarker)
	if start < 0 {
		t.Fatalf("missing bootstrap script tag in output:\n%s", out)
	}
	rest := out[start+len(startMarker):]
	end := strings.Index(rest, "</script>")
	if end < 0 {
		t.Fatalf("unterminated bootstrap script tag")
	}

	var decoded bootstrapPayload
	if err := json.Unmarshal([]byte(rest[:end]), &decoded); err != nil {
		t.Fatalf("unmarshal injected JSON: %v (raw=%s)", err, rest[:end])
	}
	if decoded.Platform != "macos" {
		t.Fatalf("decoded platform = %q, want macos", decoded.Platform)
	}
	if decoded.Snapshot == nil || !decoded.Snapshot.IsConnected || decoded.Snapshot.ActiveProfileID != snap.ActiveProfileID {
		t.Fatalf("decoded snapshot mismatch: %+v", decoded.Snapshot)
	}
	if decoded.Snapshot.LastError != snap.LastError {
		t.Fatalf("decoded lastError = %q, want %q", decoded.Snapshot.LastError, snap.LastError)
	}
}

func TestBootstrapMiddlewareRoutesAndPassthrough(t *testing.T) {
	t.Setenv("FRONTEND_DEVSERVER_URL", "")

	assets := fstest.MapFS{
		"index.html": {Data: []byte("<html><head></head><body>ok</body></html>")},
	}
	var cache snapshotCache
	cache.Store(cgwruntime.Snapshot{
		IsConnected: true,
		HasProfile:  true,
	})

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("passthrough"))
	})

	handler := newBootstrapMiddleware(assets, "windows", cache.Load)(next)

	// 1. GET / serves bootstrapped HTML with windows platform.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if nextCalled {
		t.Fatal("expected root GET / to be served by bootstrap middleware")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `data-platform="windows"`) || !strings.Contains(body, `"connected":true`) {
		t.Fatalf("unexpected GET / body: %s", body)
	}

	// 2. HEAD / returns headers without body.
	headReq := httptest.NewRequest(http.MethodHead, "/index.html", nil)
	headRec := httptest.NewRecorder()
	handler.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /index.html status=%d len=%d, want 200 and empty body", headRec.Code, headRec.Body.Len())
	}

	// 3. /wails/runtime and static assets pass directly to next.
	for _, path := range []string{"/wails/runtime", "/assets/index.js"} {
		nextCalled = false
		pReq := httptest.NewRequest(http.MethodGet, path, nil)
		pRec := httptest.NewRecorder()
		handler.ServeHTTP(pRec, pReq)
		if !nextCalled || pRec.Code != http.StatusAccepted {
			t.Fatalf("path %q did not pass through cleanly: nextCalled=%v status=%d", path, nextCalled, pRec.Code)
		}
	}

	// 4. POST / passes through untouched.
	nextCalled = false
	postReq := httptest.NewRequest(http.MethodPost, "/", nil)
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if !nextCalled {
		t.Fatal("expected POST / to pass through")
	}
}

func TestPlatformNameMapping(t *testing.T) {
	if got := platformName("darwin"); got != "macos" {
		t.Fatalf("platformName(darwin) = %q, want macos", got)
	}
	if got := platformName("windows"); got != "windows" {
		t.Fatalf("platformName(windows) = %q, want windows", got)
	}
	if got := platformName("linux"); got != "linux" {
		t.Fatalf("platformName(linux) = %q, want linux", got)
	}
}
