package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardReadOnlyAndEmbeddedUI(t *testing.T) {
	h := NewHandler()

	req := httptest.NewRequest(http.MethodGet, "/_lakban/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_lakban/ status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "lakban") || !strings.Contains(rec.Body.String(), "/_lakban/api/events") {
		t.Fatalf("unexpected dashboard HTML: %s", rec.Body.String())
	}

	postReq := httptest.NewRequest(http.MethodPost, "/_lakban/", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /_lakban/ status = %d, want 405", postRec.Code)
	}
}
