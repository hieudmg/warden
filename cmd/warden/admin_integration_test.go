package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"warden/internal/model"
	"warden/internal/store"
)

func TestHubAdminRetiresOperationsButTransfersAllData(t *testing.T) {
	src := startWishDataJourney(t, func(s *store.Store, _ string) {
		if _, err := s.CreateSSH(context.Background(), model.SSHProfile{
			Name: "fixture-ssh", Host: "unused.invalid", Port: 22, Username: "fixture", Password: []byte("fixture-only"), JumpConnectionIDs: "[]",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateDB(context.Background(), model.DBProfile{
			Name: "fixture-db", Host: "unused.invalid", Port: 3306, Username: "fixture", Password: []byte("fixture-only"),
			Databases: []model.DatabaseInfo{{Name: "app", IsDefault: true}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateReport(context.Background(), "retained-project", "retained-title", "retained-summary", "fixture"); err != nil {
			t.Fatal(err)
		}
	})
	base := strings.TrimSuffix(src.url, "/api/v1/settings/wish")
	for _, route := range []struct{ method, path string }{
		{"GET", "/projects"}, {"GET", "/reports"},
		{"GET", "/api/v1/projects"}, {"POST", "/api/v1/projects"},
		{"GET", "/api/v1/projects/retained-project/reports"}, {"POST", "/api/v1/reports"},
		{"GET", "/api/v1/transport/ssh/1"}, {"GET", "/api/v1/transport/db/1"},
		{"POST", "/api/v1/http-connections/1/request"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			requestCLIAdmin(t, route.method, base+route.path, nil, http.StatusNotFound, nil)
		})
	}

	for _, path := range []string{"ssh-connections", "db-connections", "http-connections", "groups", "key-pairs", "settings/wish"} {
		requestCLIAdmin(t, http.MethodGet, base+"/api/v1/"+path, nil, http.StatusOK, nil)
	}

	var exported model.DataBundle
	requestCLIAdmin(t, http.MethodGet, base+"/api/v1/data/export", nil, http.StatusOK, &exported)
	if len(exported.Projects) != 1 || len(exported.Reports) != 1 {
		t.Fatalf("projects/reports missing from export: %d/%d", len(exported.Projects), len(exported.Reports))
	}
	if exported.Projects[0].Name != "retained-project" || exported.Reports[0].Title != "retained-title" ||
		exported.Reports[0].Summary != "retained-summary" || exported.Reports[0].AgentModel != "fixture" {
		t.Fatal("export changed the retained records")
	}

	dst := startWishDataJourney(t, func(*store.Store, string) {})
	base = strings.TrimSuffix(dst.url, "/api/v1/settings/wish")
	requestCLIAdmin(t, http.MethodPost, base+"/api/v1/data/import", exported, http.StatusNoContent, nil)
	var restored model.DataBundle
	requestCLIAdmin(t, http.MethodGet, base+"/api/v1/data/export", nil, http.StatusOK, &restored)
	for _, pair := range [][2]any{{exported.Projects, restored.Projects}, {exported.Reports, restored.Reports}} {
		before, _ := json.Marshal(pair[0])
		after, _ := json.Marshal(pair[1])
		if !bytes.Equal(before, after) {
			t.Fatalf("round-trip changed retained records: %s -> %s", before, after)
		}
	}
}
