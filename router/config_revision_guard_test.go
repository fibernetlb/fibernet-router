package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConfigurationRevisionRejectsStaleSaveBeforeKernelWork(t *testing.T) {
	e := &Engine{Dir: t.TempDir(), Run: func(c Command) (string, error) { t.Fatalf("stale request ran command %v", c.Args); return "", nil }}
	if _, err := e.apply(Config{}, "stale"); !errors.Is(err, errConfigurationRevision) {
		t.Fatal(err)
	}
	s := &Server{Engine: e, session: "revision-test"}
	for _, path := range []string{"plan", "apply"} {
		r := httptest.NewRequest("POST", "http://localhost/api/"+path, strings.NewReader("{}"))
		r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "revision-test"})
		r.Header.Set("If-Match", `"stale"`)
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != 409 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "draft was kept") {
			t.Fatal(w.Body.String())
		}
	}
}
