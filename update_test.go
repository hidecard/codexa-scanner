package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSemverNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"1.6.0", "1.5.0", true},
		{"v1.5.1", "1.5.0", true},
		{"2.0.0", "1.9.9", true},
		{"1.5.0", "1.5.0", false},
		{"1.4.9", "1.5.0", false},
		{"garbage", "1.5.0", false},
	}
	for _, c := range cases {
		if got := semverNewer(c.latest, c.current); got != c.want {
			t.Errorf("semverNewer(%q,%q)=%v want %v", c.latest, c.current, got, c.want)
		}
	}
}

func TestCheckForUpdatesMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v99.0.0","html_url":"https://example.com/r"}`)
	}))
	defer srv.Close()
	old := updateEndpoint
	updateEndpoint = srv.URL
	defer func() { updateEndpoint = old }()
	app := &App{}
	info := app.CheckForUpdates(true)
	if !info.UpdateAvailable || info.Latest != "99.0.0" || info.URL != "https://example.com/r" || info.Error != "" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestCheckForUpdatesOfflineSafe(t *testing.T) {
	old := updateEndpoint
	updateEndpoint = "http://127.0.0.1:1/nope"
	defer func() { updateEndpoint = old }()
	app := &App{}
	info := app.CheckForUpdates(true)
	if info.Error == "" || info.UpdateAvailable {
		t.Fatalf("expected offline error, got %+v", info)
	}
}
