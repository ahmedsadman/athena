// Package audit records security-relevant actions and consumer reads.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"athena/internal/store"
)

// Actor types.
const (
	ActorAdmin     = "admin"
	ActorCLI       = "cli"
	ActorAnonymous = "anonymous"
	ActorToken     = "token"
)

// Entry is one audit event. Detail must never contain secret values.
type Entry struct {
	ActorType, ActorLabel, Event, Project, Environment, Detail, IP, UserAgent string
	Meta                                                                      map[string]any
}

// Record is a stored Entry.
type Record struct {
	ID int64
	TS time.Time
	Entry
}

// Filter selects records. Zero Limit means 50.
type Filter struct {
	Project, Area string
	Limit, Offset int
}

// Logger writes and reads the audit log.
type Logger struct {
	st  *store.Store
	now func() time.Time
}

// NewLogger returns a Logger backed by st.
func NewLogger(st *store.Store) *Logger {
	return &Logger{st: st, now: time.Now}
}

// Log appends an entry using q (which may be a transaction); a nil q uses the store DB.
func (l *Logger) Log(ctx context.Context, q store.Querier, e Entry) error {
	if !knownEvent(e.Event) {
		return fmt.Errorf("audit: unknown event %q", e.Event)
	}
	if q == nil {
		q = l.st.DB
	}
	meta := ""
	if len(e.Meta) > 0 {
		b, err := json.Marshal(e.Meta)
		if err != nil {
			return fmt.Errorf("audit: encode meta: %w", err)
		}
		meta = string(b)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO audit_log
		(ts, actor_type, actor_label, event, project, environment, detail, ip, user_agent, meta_json)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		l.now().UTC().Unix(), e.ActorType, e.ActorLabel, e.Event, e.Project, e.Environment,
		e.Detail, e.IP, e.UserAgent, meta)
	if err != nil {
		return fmt.Errorf("audit: insert: %w", err)
	}
	return nil
}

// List returns records newest first plus the total matching count.
func (l *Logger) List(ctx context.Context, f Filter) ([]Record, int, error) {
	var conds []string
	var args []any
	if f.Project != "" {
		conds = append(conds, "project = ?")
		args = append(args, f.Project)
	}
	if f.Area != "" {
		evs, ok := Areas[f.Area]
		if !ok {
			return nil, 0, fmt.Errorf("audit: unknown area %q", f.Area)
		}
		conds = append(conds, "event IN (?"+strings.Repeat(",?", len(evs)-1)+")")
		for _, e := range evs {
			args = append(args, e)
		}
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := l.st.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("audit: count: %w", err)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := max(f.Offset, 0)
	rows, err := l.st.DB.QueryContext(ctx, `SELECT id, ts, actor_type, actor_label, event, project,
		environment, detail, ip, user_agent, meta_json FROM audit_log`+where+
		" ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	recs := []Record{}
	for rows.Next() {
		var r Record
		var ts int64
		var meta string
		if err := rows.Scan(&r.ID, &ts, &r.ActorType, &r.ActorLabel, &r.Event, &r.Project,
			&r.Environment, &r.Detail, &r.IP, &r.UserAgent, &meta); err != nil {
			return nil, 0, fmt.Errorf("audit: scan: %w", err)
		}
		r.TS = time.Unix(ts, 0).UTC()
		if meta != "" {
			if err := json.Unmarshal([]byte(meta), &r.Meta); err != nil {
				return nil, 0, fmt.Errorf("audit: decode meta: %w", err)
			}
		}
		recs = append(recs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("audit: list: %w", err)
	}
	return recs, total, nil
}

// Purge deletes entries older than olderThan and returns how many were removed.
func (l *Logger) Purge(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := l.now().Add(-olderThan).UTC().Unix()
	res, err := l.st.DB.ExecContext(ctx, "DELETE FROM audit_log WHERE ts < ?", cutoff)
	if err != nil {
		return 0, fmt.Errorf("audit: purge: %w", err)
	}
	return res.RowsAffected()
}

// Projects returns distinct non-empty project names, sorted.
func (l *Logger) Projects(ctx context.Context) ([]string, error) {
	rows, err := l.st.DB.QueryContext(ctx, "SELECT DISTINCT project FROM audit_log WHERE project <> '' ORDER BY project")
	if err != nil {
		return nil, fmt.Errorf("audit: projects: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
