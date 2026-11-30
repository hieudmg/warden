package profiles

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"warden/internal/model"
	"warden/internal/server"
	"warden/internal/store"
)

func (h *Handler) registerHTTP(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/http-connections", h.listHTTP)
	mux.HandleFunc("POST /api/v1/http-connections", h.createHTTP)
	mux.HandleFunc("GET /api/v1/http-connections/{id}", h.getHTTP)
	mux.HandleFunc("PUT /api/v1/http-connections/{id}", h.updateHTTP)
	mux.HandleFunc("DELETE /api/v1/http-connections/{id}", h.deleteHTTP)
	mux.HandleFunc("PUT /api/v1/http-connections/{id}/archive", func(w http.ResponseWriter, r *http.Request) { h.setArchive(w, r, "http") })
	mux.HandleFunc("POST /api/v1/http-connections/{id}/request", h.proxyHTTP)
}

func redactHTTP(p model.HTTPProfile) model.HTTPConnection {
	return model.HTTPConnection{
		ID: p.ID, Name: p.Name, Origin: p.Origin, AuthType: p.AuthType,
		Note: p.Note, GroupID: p.GroupID, GroupName: p.GroupName,
		HasCredential: len(p.Credential) > 0,
		HasUsername:   len(p.Username) > 0,
		HasPassword:   len(p.Password) > 0,
		Archived:      p.Archived, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}
func httpProfileFromRequest(id int64, r model.HTTPConnectionRequest) model.HTTPProfile {
	p := model.HTTPProfile{ID: id, Name: r.Name, Origin: r.Origin, AuthType: r.AuthType, Note: r.Note, GroupID: r.GroupID}
	if r.Credential != nil {
		p.Credential = []byte(*r.Credential)
	}
	if r.Username != nil {
		p.Username = []byte(*r.Username)
	}
	if r.Password != nil {
		p.Password = []byte(*r.Password)
	}
	return p
}
func (h *Handler) httpStoreError(w http.ResponseWriter, r *http.Request, op string, id int64, err error) {
	h.record(r, "http_connection."+op, "http_connection", strconv.FormatInt(id, 10), "failure", err, nil)
	writeStoreError(w, err)
}
func (h *Handler) listHTTP(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListHTTP(r.Context())
	if err != nil {
		h.httpStoreError(w, r, "list", 0, err)
		return
	}
	out := make([]model.HTTPConnection, 0, len(list))
	for _, p := range list {
		out = append(out, redactHTTP(p))
	}
	h.record(r, "http_connection.list", "http_connection", "", "success", nil, nil)
	server.WriteJSON(w, http.StatusOK, out)
}
func (h *Handler) createHTTP(w http.ResponseWriter, r *http.Request) {
	var req model.HTTPConnectionRequest
	if err := decodeStrict(w, r, &req); err != nil {
		h.record(r, "http_connection.create", "http_connection", "", "failure", err, nil)
		writeDecodeError(w, err)
		return
	}
	p, err := h.store.CreateHTTP(r.Context(), httpProfileFromRequest(0, req))
	if err != nil {
		h.httpStoreError(w, r, "create", 0, err)
		return
	}
	h.record(r, "http_connection.create", "http_connection", strconv.FormatInt(p.ID, 10), "success", nil, nil)
	server.WriteJSON(w, http.StatusCreated, redactHTTP(p))
}
func (h *Handler) getHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := h.store.GetHTTP(r.Context(), id)
	if err != nil {
		h.httpStoreError(w, r, "get", id, err)
		return
	}
	h.record(r, "http_connection.get", "http_connection", strconv.FormatInt(id, 10), "success", nil, nil)
	server.WriteJSON(w, http.StatusOK, redactHTTP(p))
}
func (h *Handler) updateHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req model.HTTPConnectionRequest
	if err := decodeStrict(w, r, &req); err != nil {
		h.record(r, "http_connection.update", "http_connection", strconv.FormatInt(id, 10), "failure", err, nil)
		writeDecodeError(w, err)
		return
	}
	if err := h.store.UpdateHTTP(r.Context(), httpProfileFromRequest(id, req)); err != nil {
		h.httpStoreError(w, r, "update", id, err)
		return
	}
	p, err := h.store.GetHTTP(r.Context(), id)
	if err != nil {
		h.httpStoreError(w, r, "update", id, err)
		return
	}
	h.record(r, "http_connection.update", "http_connection", strconv.FormatInt(id, 10), "success", nil, nil)
	server.WriteJSON(w, http.StatusOK, redactHTTP(p))
}
func (h *Handler) deleteHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.DeleteHTTP(r.Context(), id); err != nil {
		h.httpStoreError(w, r, "delete", id, err)
		return
	}
	h.record(r, "http_connection.delete", "http_connection", strconv.FormatInt(id, 10), "success", nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) proxyHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), model.HTTPOperationTimeout)
	defer cancel()
	// Bound slow incoming body reads as well as upstream work. ResponseController
	// follows middleware Unwrap; deadlines are reset before connection reuse.
	controller := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline.Add(time.Second))
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(callbackDone); _ = controller.SetReadDeadline(time.Now()) })
	defer func() {
		if !stop() {
			<-callbackDone
		}
		// Flush while the write budget still applies. On a failed delivery or
		// cancellation leave the connection unusable rather than allowing the
		// server's final buffered flush/body drain to run without a deadline.
		if err := controller.Flush(); err != nil || ctx.Err() != nil {
			_ = controller.SetReadDeadline(time.Now())
			_ = controller.SetWriteDeadline(time.Now())
			return
		}
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}()
	var req model.HTTPProxyRequest
	if err := decodeStrictLimit(w, r, &req, 2<<20); err != nil {
		writeDecodeError(w, err)
		return
	}
	if len(req.Body) > model.HTTPMaxRequestBytes {
		writeDecodeError(w, errPayloadTooLarge)
		return
	}
	out, err := executeHTTP(ctx, req, func() (model.HTTPProfile, error) {
		p, err := h.store.GetHTTP(ctx, id)
		// Keep the requested ID for failure audit records.
		p.ID = id
		return p, err
	}, func(id int64, result string, err error, fields map[string]any) {
		h.record(r, "http_connection.request", "http_connection", strconv.FormatInt(id, 10), result, err, fields)
	})
	if err != nil {
		var failure proxyFailure
		switch {
		case !errors.As(err, &failure):
			server.WriteError(w, http.StatusInternalServerError, server.ErrInternal, "internal server error")
		case failure.storeErr != nil:
			writeStoreError(w, failure.storeErr)
		default:
			server.WriteError(w, failure.status, failure.code, failure.message)
		}
		return
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// RequestHTTPByName executes a Wish request using the same one-shot policy
// as the web route, without exposing HTTP profile credentials to the caller.
func (h *Handler) RequestHTTPByName(ctx context.Context, name, source string, req model.HTTPProxyRequest) (model.HTTPProxyResponse, error) {
	return executeHTTP(ctx, req, func() (model.HTTPProfile, error) {
		return h.store.GetActiveHTTPByName(ctx, name)
	}, func(id int64, result string, err error, fields map[string]any) {
		// A revoked or disconnected caller can still have reached upstream.
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := h.audit.Record(auditCtx, "http_connection.request", "http_connection", strconv.FormatInt(id, 10), source, result, err, fields); err != nil {
			slog.Warn("Wish HTTP audit write failed")
		}
	})
}

type proxyAudit func(id int64, result string, err error, fields map[string]any)

type proxyFailure struct {
	status        int
	code, message string
	storeErr      error
}

func (e proxyFailure) Error() string { return e.message }

func executeHTTP(ctx context.Context, req model.HTTPProxyRequest, load func() (model.HTTPProfile, error), record proxyAudit) (model.HTTPProxyResponse, error) {
	if len(req.Body) > model.HTTPMaxRequestBytes {
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusRequestEntityTooLarge, server.ErrPayloadTooLarge, errPayloadTooLarge.Error(), nil}
	}
	if err := model.ValidateHTTPProxyRequest(req); err != nil {
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusBadRequest, server.ErrInvalidRequest, err.Error(), nil}
	}
	p, err := load()
	if err == nil && p.Archived {
		err = store.ErrNotFound
	}
	if err != nil {
		message := "could not resolve HTTP connection"
		if errors.Is(err, store.ErrNotFound) {
			message = "connection not found"
		}
		record(p.ID, "failure", errors.New(message), nil)
		return model.HTTPProxyResponse{}, proxyFailure{message: message, storeErr: err}
	}
	// Revalidate at the execution boundary as imported/external rows must not
	// permit origin overrides. The credential modes are deliberately exclusive.
	if err := model.ValidateHTTPOrigin(p.Origin); err != nil {
		record(p.ID, "failure", errors.New("invalid stored origin"), nil)
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusInternalServerError, server.ErrInternal, "internal server error", nil}
	}
	if (p.AuthType == "basic" && (len(p.Username) == 0 || len(p.Password) == 0)) || ((p.AuthType == "bearer" || p.AuthType == "x_api_key") && len(p.Credential) == 0) {
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusBadRequest, server.ErrValidation, "HTTP profile credentials are incomplete", nil}
	}
	up, err := http.NewRequestWithContext(ctx, req.Method, p.Origin+req.Path, bytes.NewReader(req.Body))
	if err != nil {
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusBadRequest, server.ErrInvalidRequest, "invalid upstream request", nil}
	}
	if req.ContentType != "" {
		up.Header.Set("Content-Type", req.ContentType)
	} else if req.Body != nil {
		up.Header.Set("Content-Type", "application/json")
	}
	switch p.AuthType {
	case "bearer":
		up.Header.Set("Authorization", "Bearer "+string(p.Credential))
	case "x_api_key":
		up.Header.Set("X-API-Key", string(p.Credential))
	case "basic":
		up.SetBasicAuth(string(p.Username), string(p.Password))
	default:
		return model.HTTPProxyResponse{}, proxyFailure{http.StatusBadRequest, server.ErrValidation, "invalid HTTP profile authentication", nil}
	}
	// A fresh transport, no Jar, no ambient proxy, and no reusable connections
	// prevent state or credentials crossing operations. TLS verification stays on.
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  model.HTTPOperationTimeout,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(up)
	if err != nil {
		return model.HTTPProxyResponse{}, upstreamFailure(ctx, p.ID, record)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, model.HTTPMaxResponseBytes+1))
	if err != nil || ctx.Err() != nil || len(body) > model.HTTPMaxResponseBytes {
		return model.HTTPProxyResponse{}, upstreamFailure(ctx, p.ID, record)
	}
	record(p.ID, "success", nil, map[string]any{"status_code": resp.StatusCode})
	return model.HTTPProxyResponse{StatusCode: resp.StatusCode, Body: body}, nil
}

func upstreamFailure(ctx context.Context, id int64, record proxyAudit) error {
	status := http.StatusBadGateway
	message := "upstream request failed"
	if ctx.Err() != nil {
		status = http.StatusGatewayTimeout
		message = "upstream request canceled or timed out"
	}
	record(id, "failure", errors.New(message), nil)
	return proxyFailure{status, server.ErrInternal, message, nil}
}
