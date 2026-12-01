package db

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-sql-driver/mysql"

	"warden/internal/model"
)

// MaxSQLBytes bounds a single SQL statement sent to the database.
const MaxSQLBytes = 1 << 20 // 1 MiB

// QueryOptions controls database result presentation.
type QueryOptions struct {
	// NonInteractive emits TSV output and suppresses decorative
	// status text such as "Query OK".
	NonInteractive bool
}

// DialContextFunc dials a database connection for the MySQL driver. The
// network and address arguments match mysql.Config.DialFunc.
type DialContextFunc func(context.Context, string, string) (net.Conn, error)

func validateSQL(sqlText string) error {
	if strings.TrimSpace(sqlText) == "" {
		return errors.New("empty SQL query")
	}
	if len(sqlText) > MaxSQLBytes {
		return fmt.Errorf("SQL query exceeds %d bytes", MaxSQLBytes)
	}
	return nil
}

func mysqlConnector(bundle model.DBBundle, dial DialContextFunc, logger mysql.Logger) (driver.Connector, error) {
	cfg := mysql.Config{
		User:   bundle.Username,
		Passwd: string(bundle.Password),
		Net:    "tcp",
		Addr:   net.JoinHostPort(bundle.Host, strconv.Itoa(bundle.Port)),
		DBName: bundle.Database,
		// The MySQL wire packet adds a 1-byte COM_QUERY header to the SQL
		// text, so MaxAllowedPacket must be one byte larger than the input
		// bound: a query of exactly MaxSQLBytes must not be rejected by the
		// driver with ErrPktTooLarge.
		MaxAllowedPacket:     MaxSQLBytes + 1,
		AllowNativePasswords: true,
		Logger:               logger,
	}
	if dial != nil {
		cfg.DialFunc = dial
	}

	return mysql.NewConnector(&cfg)
}

// WriteResult renders a completed query using the same format for local and
// hosted execution. Cells are already normalized by scanRow.
func WriteResult(out io.Writer, cols []string, values [][]string, options QueryOptions) error {
	if len(cols) == 0 {
		if !options.NonInteractive {
			_, err := fmt.Fprintln(out, "Query OK")
			return err
		}
		return nil
	}
	if options.NonInteractive {
		return writeTSV(out, cols, values)
	}
	return writeTable(out, cols, values)
}

// formatRow converts scanned database values to printable strings. nil
// becomes NULL; byte slices (MySQL text columns) become strings.
func formatRow[T any](raw []T) []string {
	row := make([]string, len(raw))
	for i, v := range raw {
		switch t := any(v).(type) {
		case nil:
			row[i] = "NULL"
		case []byte:
			row[i] = sanitizeCell(string(t))
		default:
			row[i] = sanitizeCell(fmt.Sprint(t))
		}
	}
	return row
}

// sanitizeCell replaces control characters that would break tabular output
// or corrupt a terminal. Each control rune (C0, DEL, and NUL included) is
// replaced by a single space; printable Unicode is preserved. The mapping
// is strictly 1:1 per rune, so output never grows.
func sanitizeCell(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// writeTSV renders columns and rows as tab-separated records. Cell control
// characters have already been replaced by formatRow; headers are sanitized
// here as well so each record remains one physical line.
func writeTSV(out io.Writer, cols []string, rows [][]string) error {
	var b strings.Builder
	writeTSVRow(&b, cols)
	for _, row := range rows {
		writeTSVRow(&b, row)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeTSVRow(b *strings.Builder, cells []string) {
	for i, cell := range cells {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(sanitizeCell(cell))
	}
	b.WriteByte('\n')
}

// writeTable renders columns and rows as a fixed ASCII table.
func writeTable(out io.Writer, cols []string, rows [][]string) error {
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = len(c)
	}
	for _, r := range rows {
		for i := range cols {
			if len(r[i]) > widths[i] {
				widths[i] = len(r[i])
			}
		}
	}

	var b strings.Builder
	b.WriteString(border(widths) + "\n")
	writeTableRow(&b, widths, cols)
	b.WriteString(border(widths) + "\n")
	for _, r := range rows {
		writeTableRow(&b, widths, r)
	}
	b.WriteString(border(widths) + "\n")
	_, err := io.WriteString(out, b.String())
	return err
}

func border(widths []int) string {
	var b strings.Builder
	for _, w := range widths {
		b.WriteByte('+')
		b.WriteString(strings.Repeat("-", w+2))
	}
	b.WriteByte('+')
	return b.String()
}

func writeTableRow(b *strings.Builder, widths []int, cells []string) {
	for i, w := range widths {
		b.WriteString("| ")
		b.WriteString(cells[i])
		if pad := w - len(cells[i]); pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
		b.WriteByte(' ')
	}
	b.WriteByte('|')
	b.WriteByte('\n')
}
