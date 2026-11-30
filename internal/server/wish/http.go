package wish

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"warden/internal/server"
	"warden/internal/server/audit"
	"warden/internal/store"
)

const settingsPath = "/api/v1/settings/wish"

func (m *Manager) Register(mux *http.ServeMux, rec *audit.Recorder) {
	mux.HandleFunc("GET "+settingsPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		view, err := m.settingsView()
		if err != nil {
			server.WriteError(w, http.StatusServiceUnavailable, "wish_unavailable", err.Error())
			return
		}
		server.WriteJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("PUT "+settingsPath, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled *bool `json:"enabled"`
			Port    *int  `json:"port"`
		}
		if !decodeSettings(w, r, &req) {
			return
		}
		if req.Enabled == nil || req.Port == nil {
			server.WriteError(w, http.StatusBadRequest, server.ErrValidation, "enabled and port are required")
			return
		}
		view, err := m.update(r.Context(), *req.Enabled, *req.Port)
		writeSettings(w, r, rec, "wish.update", http.StatusOK, view, err)
	})
	mux.HandleFunc("POST "+settingsPath+"/keys", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
		}
		if !decodeSettings(w, r, &req) {
			return
		}
		view, err := m.enroll(r.Context(), req.Name, req.PublicKey)
		writeSettings(w, r, rec, "wish.enroll", http.StatusCreated, view, err)
	})
	mux.HandleFunc("DELETE "+settingsPath+"/keys", func(w http.ResponseWriter, r *http.Request) {
		fingerprint := r.URL.Query().Get("fingerprint")
		if fingerprint == "" {
			server.WriteError(w, http.StatusBadRequest, server.ErrValidation, "fingerprint is required")
			return
		}
		view, err := m.revoke(r.Context(), fingerprint)
		writeSettings(w, r, rec, "wish.revoke", http.StatusOK, view, err)
	})
}

func decodeSettings(w http.ResponseWriter, r *http.Request, dest any) bool {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		server.WriteError(w, http.StatusUnsupportedMediaType, server.ErrInvalidRequest, "Content-Type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 24*1024)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err := d.Decode(dest)
	if err == nil {
		err = d.Decode(new(any))
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		server.WriteError(w, http.StatusRequestEntityTooLarge, server.ErrPayloadTooLarge, "Wish settings request is too large")
	} else {
		server.WriteError(w, http.StatusBadRequest, server.ErrInvalidRequest, "expected one JSON object with known fields")
	}
	return false
}

func writeSettings(w http.ResponseWriter, r *http.Request, rec *audit.Recorder, op string, status int, view settingsView, err error) {
	result := "success"
	var safeErr error
	if err != nil {
		result = "failure"
		safeErr = errors.New("Wish settings change failed")
	}
	if auditErr := rec.RecordRequest(r.Context(), r, op, "wish_settings", "1", result, safeErr, nil); auditErr != nil {
		slog.Warn("Wish audit write failed", "operation", op)
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case err == nil:
		server.WriteJSON(w, status, view)
	case errors.Is(err, errUnavailable):
		server.WriteError(w, http.StatusServiceUnavailable, "wish_unavailable", err.Error())
	case errors.Is(err, store.ErrValidation):
		server.WriteError(w, http.StatusBadRequest, server.ErrValidation, strings.TrimPrefix(err.Error(), store.ErrValidation.Error()+": "))
	case errors.Is(err, store.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, server.ErrNotFound, "Wish key not found")
	case errors.Is(err, errConflict):
		server.WriteError(w, http.StatusConflict, server.ErrConflict, strings.TrimPrefix(err.Error(), errConflict.Error()+": "))
	default:
		server.WriteError(w, http.StatusInternalServerError, server.ErrInternal, "could not apply Wish settings")
	}
}
