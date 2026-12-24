package bench

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// memDB is a SQL database in memory that takes injected text but cannot reach
// the host: one statement at a time, nothing attached, three seconds at most.
type memDB struct {
	db   *sql.DB
	conn *sql.Conn
}

func newMemDB(e *env, schema string, args ...any) (*memDB, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		db.Close()
		return nil, err
	}
	m := &memDB{db: db, conn: conn}
	e.closers = append(e.closers, func() { conn.Close(); db.Close() })
	if _, err := conn.ExecContext(context.Background(), schema, args...); err != nil {
		return nil, err
	}
	// ATTACH and VACUUM INTO are the ways out of a SQLite database into files.
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_ATTACHED, 0); err != nil {
		return nil, err
	}
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, 1<<20); err != nil {
		return nil, err
	}
	return m, nil
}

var errManyStatements = errors.New("you can only execute one statement at a time")

// oneStatement refuses anything after a first semicolon except a comment.
func oneStatement(q string) bool {
	_, rest, ok := strings.Cut(q, ";")
	if !ok {
		return true
	}
	rest = strings.TrimSpace(rest)
	return rest == "" || (strings.HasPrefix(rest, "--") && !strings.ContainsAny(rest, "\n\r"))
}

// query runs text that may hold injected SQL. It must start with SELECT.
func (m *memDB) query(ctx context.Context, q string, args ...any) ([][]string, error) {
	if !strings.HasPrefix(q, "SELECT ") || !oneStatement(q) {
		return nil, errManyStatements
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := m.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := [][]string{}
	for rows.Next() && len(out) < 500 {
		vals, ptr := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptr[i] = &vals[i]
		}
		if err := rows.Scan(ptr...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
			case []byte:
				row[i] = clip(string(x), 4096)
			default:
				row[i] = clip(fmt.Sprint(x), 4096)
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
