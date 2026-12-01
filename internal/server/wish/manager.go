// Package wish owns the experimental SSH listener and its web-administered policy.
package wish

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/crypto/ssh"

	clientdb "warden/internal/client/db"
	"warden/internal/model"
	"warden/internal/server/audit"
	"warden/internal/server/profiles"
	"warden/internal/store"
)

var errConflict = errors.New("Wish settings conflict")
var errUnavailable = errors.New("Wish unavailable")

type callerKeyView struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type settingsView struct {
	Enabled            bool            `json:"enabled"`
	Port               int             `json:"port"`
	Address            string          `json:"address"`
	Listening          bool            `json:"listening"`
	ListenerError      string          `json:"listener_error"`
	HostPublicKey      string          `json:"host_public_key"`
	HostKeyFingerprint string          `json:"host_key_fingerprint"`
	Keys               []callerKeyView `json:"keys"`
}

type Manager struct {
	store            *store.Store
	resolveSSHBundle func(context.Context, int64) (model.SSHBundle, error)
	profiles         *profiles.Handler
	resolver         *profiles.Resolver
	streamDBQuery    func(context.Context, model.DBBundle, string, *clientdb.HostedRoute, func([]string) error) error
	dataSlots        chan struct{}
	portWatchSlots   chan struct{}
	host             string
	httpPort         int

	mu          sync.Mutex // Serializes persistence, listener replacement and HTTP snapshots.
	authority   *os.File
	unavailable error
	settings    store.WishSettings
	hostPublic  ssh.PublicKey
	listener    *listener
	listenError string
	closed      bool
}

func NewManager(ctx context.Context, s *store.Store, httpAddr string) *Manager {
	host, httpPort, _ := net.SplitHostPort(httpAddr)
	port, _ := strconv.Atoi(httpPort)
	resolver := profiles.NewResolver(s)
	m := &Manager{
		store: s, resolveSSHBundle: resolver.ResolveSSHBundle, resolver: resolver, host: host, httpPort: port,
		profiles: profiles.New(s, audit.New(s)), streamDBQuery: clientdb.StreamHostedQuery,
		dataSlots: make(chan struct{}, maxWishDataOperations), portWatchSlots: make(chan struct{}, maxWishPortWatches),
	}
	authority, err := s.AcquireWishAuthority(ctx)
	if err != nil {
		reason := "cannot secure exclusive ownership of the Wish database"
		if errors.Is(err, store.ErrWishAuthorityHeld) {
			reason = "another server owns Wish for this database; restart this server after the owner exits"
		}
		m.markUnavailable(reason, err)
		return m
	}
	m.authority = authority

	// Read even disabled state only as owner. Never replace a persisted
	// host identity that cannot be decrypted or parsed.
	cfg, err := s.GetWishSettings(ctx)
	if err != nil {
		m.markUnavailable("cannot load persisted Wish settings or host identity", err)
		return m
	}
	if len(cfg.HostKey) != 0 {
		signer, err := ssh.ParsePrivateKey(cfg.HostKey)
		if err != nil {
			clear(cfg.HostKey)
			m.markUnavailable("invalid persisted Wish host identity", err)
			return m
		}
		m.hostPublic = signer.PublicKey()
	}
	if cfg.Enabled && (len(cfg.Keys) == 0 || m.hostPublic == nil) {
		clear(cfg.HostKey)
		m.markUnavailable("enabled Wish settings are missing keys", nil)
		return m
	}
	m.settings = cfg
	if cfg.Enabled {
		if l, err := m.prepareListener(cfg); err != nil {
			m.listenError = err.Error()
		} else {
			m.listener = l
			l.start()
		}
	}
	return m
}

func (m *Manager) markUnavailable(reason string, cause error) {
	m.unavailable = fmt.Errorf("%w: %s", errUnavailable, reason)
	slog.Warn(m.unavailable.Error(), "cause", cause)
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.listener != nil {
		m.listener.stop()
		m.listener = nil
	}
	clear(m.settings.HostKey)
	if m.authority != nil {
		_ = m.authority.Close()
		m.authority = nil
	}
}

func (m *Manager) availableLocked() error {
	if m.closed {
		return fmt.Errorf("%w: server is shutting down", errUnavailable)
	}
	return m.unavailable
}

func (m *Manager) settingsView() (settingsView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.availableLocked(); err != nil {
		return settingsView{}, err
	}
	return m.viewLocked(), nil
}

func (m *Manager) viewLocked() settingsView {
	v := settingsView{
		Enabled: m.settings.Enabled, Port: m.settings.Port,
		Address: m.address(m.settings.Port), Listening: m.listener != nil && m.listener.running(),
		ListenerError: m.listenError, Keys: make([]callerKeyView, 0, len(m.settings.Keys)),
	}
	if m.listener != nil && !v.Listening {
		v.ListenerError = "Wish listener stopped unexpectedly; apply the settings to retry"
	}
	if m.hostPublic != nil {
		v.HostPublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(m.hostPublic)))
		v.HostKeyFingerprint = ssh.FingerprintSHA256(m.hostPublic)
	}
	for _, k := range m.settings.Keys {
		v.Keys = append(v.Keys, callerKeyView{Name: k.Name, Fingerprint: k.Fingerprint})
	}
	return v
}

func (m *Manager) address(port int) string {
	if m.host == "" {
		return ""
	}
	return net.JoinHostPort(m.host, strconv.Itoa(port))
}

func (m *Manager) prepareListener(cfg store.WishSettings) (*listener, error) {
	addr := m.address(cfg.Port)
	if addr == "" {
		return nil, fmt.Errorf("%w: Wish requires a non-empty HTTP bind host", store.ErrValidation)
	}
	if cfg.Port == m.httpPort {
		return nil, fmt.Errorf("%w: Wish cannot use the HTTP server's port", errConflict)
	}
	return newListener(addr, cfg, m.execute, m.shell, m.serveData)
}

func (m *Manager) update(ctx context.Context, enabled bool, port int) (settingsView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.availableLocked(); err != nil {
		return settingsView{}, err
	}
	if port < 1 || port > 65535 {
		return settingsView{}, fmt.Errorf("%w: port must be between 1 and 65535", store.ErrValidation)
	}
	if enabled && len(m.settings.Keys) == 0 {
		return settingsView{}, fmt.Errorf("%w: enroll at least one Wish key before enabling", store.ErrValidation)
	}
	next := m.settings
	next.Enabled, next.Port = enabled, port
	var public ssh.PublicKey
	if enabled && len(next.HostKey) == 0 {
		_, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			return settingsView{}, err
		}
		key, err := ssh.MarshalPrivateKey(private, "Warden Wish host")
		if err != nil {
			return settingsView{}, err
		}
		next.HostKey = pem.EncodeToMemory(key)
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			return settingsView{}, err
		}
		public = signer.PublicKey()
	}
	// Reserve the replacement socket before committing. It does not serve
	// until the DB write succeeds; the old listener stays live on failure.
	var replacement *listener
	if enabled && (m.listener == nil || !m.listener.running() || port != m.settings.Port) {
		var err error
		replacement, err = m.prepareListener(next)
		if err != nil {
			return settingsView{}, err
		}
	}
	if err := m.store.SaveWishSettings(ctx, next); err != nil {
		if replacement != nil {
			replacement.stop()
		}
		return settingsView{}, err
	}
	m.settings = next
	m.listenError = ""
	if public != nil {
		m.hostPublic = public
	}
	if !enabled || replacement != nil {
		if m.listener != nil {
			m.listener.stop()
		}
		m.listener = replacement
		if replacement != nil {
			replacement.start()
		}
	}
	return m.viewLocked(), nil
}

func parseCallerKey(name, raw string) (store.WishCallerKey, error) {
	name, raw = strings.TrimSpace(name), strings.TrimSpace(raw)
	if name == "" || len(name) > 120 || strings.ContainsFunc(name, unicode.IsControl) {
		return store.WishCallerKey{}, fmt.Errorf("%w: enter a key name of at most 120 bytes without control characters", store.ErrValidation)
	}
	if strings.ContainsAny(raw, "\r\n") {
		return store.WishCallerKey{}, fmt.Errorf("%w: enter one plain SSH public key line", store.ErrValidation)
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return store.WishCallerKey{}, fmt.Errorf("%w: enter one plain SSH public key line without options", store.ErrValidation)
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return store.WishCallerKey{}, fmt.Errorf("%w: enroll a public key, not an SSH certificate", store.ErrValidation)
	}
	return store.WishCallerKey{
		Name: name, Fingerprint: ssh.FingerprintSHA256(key),
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	}, nil
}

func (m *Manager) enroll(ctx context.Context, name, raw string) (settingsView, error) {
	key, err := parseCallerKey(name, raw)
	if err != nil {
		return settingsView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.availableLocked(); err != nil {
		return settingsView{}, err
	}
	for _, current := range m.settings.Keys {
		if current.Fingerprint == key.Fingerprint || current.Name == key.Name {
			return settingsView{}, fmt.Errorf("%w: that key or name is already enrolled", errConflict)
		}
	}
	if len(m.settings.Keys) >= 100 {
		return settingsView{}, fmt.Errorf("%w: at most 100 Wish keys can be enrolled", store.ErrValidation)
	}
	next := m.settings
	next.Keys = append(next.Keys, key)
	if err := m.store.SaveWishSettings(ctx, next); err != nil {
		return settingsView{}, err
	}
	m.settings = next
	if m.listener != nil {
		m.listener.enroll(key.Fingerprint)
	}
	return m.viewLocked(), nil
}

func (m *Manager) revoke(ctx context.Context, fingerprint string) (settingsView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.availableLocked(); err != nil {
		return settingsView{}, err
	}
	next := m.settings
	next.Keys = make([]store.WishCallerKey, 0, len(m.settings.Keys))
	for _, current := range m.settings.Keys {
		if current.Fingerprint != fingerprint {
			next.Keys = append(next.Keys, current)
		}
	}
	if len(next.Keys) == len(m.settings.Keys) {
		return settingsView{}, store.ErrNotFound
	}
	if next.Enabled && len(next.Keys) == 0 {
		return settingsView{}, fmt.Errorf("%w: disable Wish before revoking the last key", errConflict)
	}
	if err := m.store.SaveWishSettings(ctx, next); err != nil {
		return settingsView{}, err
	}
	m.settings = next
	if m.listener != nil {
		m.listener.revoke(fingerprint)
	}
	return m.viewLocked(), nil
}
