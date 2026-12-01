package store

import (
	"context"
	"errors"

	"warden/internal/model"
)

const (
	maxConfigSearchRows     = 4096
	maxConfigSearchField    = 16 << 10
	maxConfigSearchMetadata = 2 << 20
)

var ErrConfigSearchLimit = errors.New("config search metadata exceeds limits")

// ActiveConfigSearchMetadata projects only the fields search needs. It never
// calls profile getters (which decrypt secrets), even for the DB tunnel label.
// Names are ordered as in the legacy list endpoints, including tie-breaking
// order for configured databases. One read transaction keeps archive state
// and tunnel labels consistent across sections.
func (s *Store) ActiveConfigSearchMetadata(ctx context.Context) ([]model.SSHConnection, []model.DBConnection, []model.HTTPConnection, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	defer tx.Rollback()

	rowsLeft, bytesLeft := maxConfigSearchRows, maxConfigSearchMetadata
	check := func(count int, fields ...string) error {
		rowsLeft -= count
		for _, field := range fields {
			if len(field) > maxConfigSearchField {
				return ErrConfigSearchLimit
			}
			bytesLeft -= len(field)
		}
		if rowsLeft < 0 || bytesLeft < 0 {
			return ErrConfigSearchLimit
		}
		return nil
	}

	// Clip each projected field in SQL to one byte past the limit, so a
	// single unusually large field is detected without materializing it in Go.
	var sshConns []model.SSHConnection
	readSSH := func() error {
		rows, err := tx.QueryContext(ctx, `
			SELECT s.id, substr(CAST(s.name AS BLOB),1,?1),
			       substr(CAST(s.host AS BLOB),1,?1), COALESCE(CAST(substr(CAST(n.note AS BLOB),1,?1) AS TEXT),'')
			FROM ssh_connections s
			LEFT JOIN connection_notes n ON n.connection_type='ssh' AND n.connection_id=s.id
			WHERE s.archived=0 ORDER BY s.name LIMIT ?2`, maxConfigSearchField+1, rowsLeft+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c model.SSHConnection
			if err := rows.Scan(&c.ID, &c.Name, &c.Host, &c.Note); err != nil {
				return err
			}
			if err := check(1, c.Name, c.Host, c.Note); err != nil {
				return err
			}
			sshConns = append(sshConns, c)
		}
		return rows.Err()
	}
	var dbConns []model.DBConnection
	readDB := func() error {
		rows, err := tx.QueryContext(ctx, `
			SELECT substr(CAST(d.name AS BLOB),1,?1), substr(CAST(d.host AS BLOB),1,?1),
			       COALESCE(CAST(substr(CAST(n.note AS BLOB),1,?1) AS TEXT),''),
			       substr(CAST(d.database AS BLOB),1,?1), d.ssh_connection_id
			FROM db_connections d
			LEFT JOIN connection_notes n ON n.connection_type='db' AND n.connection_id=d.id
			WHERE d.archived=0 ORDER BY d.name LIMIT ?2`, maxConfigSearchField+1, rowsLeft+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c model.DBConnection
			var names string
			if err := rows.Scan(&c.Name, &c.Host, &c.Note, &names, &c.SSHConnectionID); err != nil {
				return err
			}
			if err := check(0, c.Name, c.Host, c.Note, names); err != nil {
				return err
			}
			c.Databases, err = decodeDatabases(names)
			if err != nil {
				return err
			}
			if err := check(len(c.Databases)); err != nil {
				return err
			}
			dbConns = append(dbConns, c)
		}
		return rows.Err()
	}
	var httpConns []model.HTTPConnection
	readHTTP := func() error {
		rows, err := tx.QueryContext(ctx, `
			SELECT substr(CAST(h.name AS BLOB),1,?1),
			       substr(CAST(h.origin AS BLOB),1,?1), COALESCE(CAST(substr(CAST(n.note AS BLOB),1,?1) AS TEXT),'')
			FROM http_connections h
			LEFT JOIN connection_notes n ON n.connection_type='http' AND n.connection_id=h.id
			WHERE h.archived=0 ORDER BY h.name LIMIT ?2`, maxConfigSearchField+1, rowsLeft+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c model.HTTPConnection
			if err := rows.Scan(&c.Name, &c.Origin, &c.Note); err != nil {
				return err
			}
			if err := check(1, c.Name, c.Origin, c.Note); err != nil {
				return err
			}
			// Fail closed if stored data no longer satisfies the origin
			// invariant; do not match or render userinfo, paths, etc.
			if err := model.ValidateHTTPOrigin(c.Origin); err != nil {
				return err
			}
			httpConns = append(httpConns, c)
		}
		return rows.Err()
	}

	for _, read := range []func() error{readSSH, readDB, readHTTP} {
		if err := read(); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, nil, err
	}
	return sshConns, dbConns, httpConns, nil
}
