package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"warden/internal/model"
)

// WishCallerKey stores a dedicated caller public key. It is not a target
// credential or an operating-system SSH login key.
type WishCallerKey struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

type WishSettings struct {
	Enabled bool
	Port    int
	Keys    []WishCallerKey
	HostKey []byte
}

func (s *Store) GetWishSettings(ctx context.Context) (WishSettings, error) {
	var cfg WishSettings
	var keys string
	var sealed []byte
	var hasHostKey bool
	err := s.db.QueryRowContext(ctx, "SELECT enabled, port, caller_keys, host_key, host_key IS NOT NULL FROM wish_settings WHERE id = 1").
		Scan(&cfg.Enabled, &cfg.Port, &keys, &sealed, &hasHostKey)
	if err != nil {
		return WishSettings{}, fmt.Errorf("load Wish settings: %w", err)
	}
	if err := json.Unmarshal([]byte(keys), &cfg.Keys); err != nil {
		return WishSettings{}, fmt.Errorf("decode Wish keys: %w", err)
	}
	if hasHostKey {
		cfg.HostKey, err = s.codec.Decrypt(sealed, []byte("wish_settings:1:host_key"))
		if err != nil {
			return WishSettings{}, fmt.Errorf("decrypt Wish host key: %w", err)
		}
		if len(cfg.HostKey) == 0 {
			return WishSettings{}, errors.New("empty persisted Wish host key")
		}
	}
	return cfg, nil
}

// SaveWishSettings commits the complete desired state in one SQLite write.
func (s *Store) SaveWishSettings(ctx context.Context, cfg WishSettings) error {
	keys, err := json.Marshal(cfg.Keys)
	if err != nil {
		return err
	}
	var sealed []byte
	if len(cfg.HostKey) != 0 {
		sealed, err = s.codec.Encrypt(cfg.HostKey, []byte("wish_settings:1:host_key"))
		if err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx, "UPDATE wish_settings SET enabled = ?, port = ?, caller_keys = ?, host_key = ? WHERE id = 1",
		cfg.Enabled, cfg.Port, string(keys), sealed)
	return err
}

// ActiveSSHIDByName selects only the exact active profile without reading
// unrelated credentials. The resolver rechecks archival when loading it.
func (s *Store) ActiveSSHIDByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM ssh_connections WHERE name = ? AND archived = 0", name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// ListWishSSHChoices reads only fields the hosted picker displays. In
// particular it never decrypts credentials or selects free-form notes.
func (s *Store) ListWishSSHChoices(ctx context.Context) ([]model.SSHConnection, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.name, s.host, s.port, COALESCE(g.name, '')
		FROM ssh_connections s LEFT JOIN groups g ON g.id = s.group_id
		WHERE s.archived = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var choices []model.SSHConnection
	for rows.Next() {
		var choice model.SSHConnection
		if err := rows.Scan(&choice.Name, &choice.Host, &choice.Port, &choice.GroupName); err != nil {
			return nil, err
		}
		choices = append(choices, choice)
	}
	return choices, rows.Err()
}
