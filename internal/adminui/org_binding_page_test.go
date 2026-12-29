package adminui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOrgBindingPageLinks(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/orgs/selected-org/bindings" {
			q := r.URL.Query()
			if q.Get("cursor") != "current" || q.Get("limit") != "50" || q.Has("q") {
				t.Errorf("binding query: %s", q.Encode())
			}
			w.Write([]byte(`{"items":[{"id":"second"}],"nextCursor":"following"}`))
			return
		}
		w.Write([]byte("[]"))
	}))
	defer proxy.Close()
	ui, err := New(Config{APIURL: proxy.URL, ManagementOrganizationID: "management-org"})
	if err != nil {
		t.Fatal(err)
	}
	w := requestWithHeaderTestSession(t, ui, "/bindings?org=selected-org&cursor=current")
	for _, link := range []string{"/bindings?cursor=current&amp;id=second&amp;org=selected-org", "/bindings?cursor=following&amp;limit=50&amp;org=selected-org"} {
		if w.Code != 200 || !strings.Contains(w.Body.String(), link) {
			t.Errorf("status %d missing %s", w.Code, link)
		}
	}
}
