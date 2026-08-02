package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gin-gonic/gin"
)

func TestHandleStaticDoesNotFallbackMissingAssetsToIndex(t *testing.T) {
	router := newStaticTestRouter()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/assets/obsolete-chunk.js", nil)
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "app-shell") {
		t.Fatalf("missing JS returned index.html: %q", recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestHandleStaticKeepsSPAFallbackForApplicationRoutes(t *testing.T) {
	router := newStaticTestRouter()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/proxy", nil)
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "app-shell") {
		t.Fatalf("SPA response status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
}

func TestHandleStaticServesExistingHashedAssetAsImmutableJavaScript(t *testing.T) {
	router := newStaticTestRouter()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/assets/current.js", nil)
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK || recorder.Body.String() != "export default 1" {
		t.Fatalf("asset response status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/javascript") {
		t.Fatalf("Content-Type = %q", got)
	}
}

func newStaticTestRouter() http.Handler {
	gin.SetMode(gin.TestMode)
	server := &Server{fs: http.FS(fstest.MapFS{
		"index.html":        {Data: []byte("<html>app-shell</html>")},
		"assets/current.js": {Data: []byte("export default 1")},
	})}
	router := gin.New()
	router.NoRoute(server.handleStatic)
	return router
}
