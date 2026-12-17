// Package store reads and writes Ex Machina snapshots: SQLite files named
// *.exm.db that hold one collection of a tenant.
//
// Snapshots contain tenant data. They are created with 0600 permissions and
// must never be committed (CLAUDE.md, hard rule 5).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (ADR-001)
)

// Extension is the required snapshot file suffix.
const Extension = ".exm.db"

// Metadata keys.
const (
	MetaSchemaVersion = "schema_version"
	MetaContentHash   = "content_hash"
	MetaCreatedAt     = "created_at"
	MetaToolVersion   = "tool_version"
	MetaTenantID      = "tenant_id"
	MetaSource        = "source"
)

// ErrSchemaVersion is returned when a snapshot was written by an
// incompatible version of Ex Machina.
var ErrSchemaVersion = errors.New("store: snapshot schema version not supported")

// Store is an open snapshot file.
type Store struct {
	db   *sql.DB
	path string
	// created is set for a snapshot made by Create. Its writes skip the
	// per-commit fsync, and Close syncs the file once (ADR-018).
	created bool
	closed  bool
	// schema is the version the file was written with.
	schema int
}

// CheckPath verifies a snapshot path ends in .exm.db and has none of the
// characters SQLite reads specially in a "file:" URI. With "#" or "?" the
// rest of the path is cut off, and "%" starts an escape, so the data
// would go to a different file, without the pragma that keeps it out of
// side files.
func CheckPath(path string) error {
	if !strings.HasSuffix(path, Extension) {
		return fmt.Errorf("store: snapshot %q must end in %s", path, Extension)
	}
	if strings.ContainsAny(path, "#?%") {
		return fmt.Errorf("store: snapshot path %q contains #, ? or %%, which SQLite would misread; choose another name", path)
	}
	return nil
}

// CheckNew is CheckPath for a snapshot that is about to be created: it also
// fails if the file exists. Commands call it before they sign in, so a
// name clash shows up before any work is done.
func CheckNew(path string) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("store: snapshot %s already exists; snapshots are never overwritten", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: %s: %w", path, err)
	}
	return nil
}

// Create makes a new, empty snapshot at path with 0600 permissions. It fails
// if the file exists, so a snapshot is never silently overwritten.
func Create(ctx context.Context, path string) (*Store, error) {
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: create %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", path, err)
	}
	s, err := open(path, true)
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	if err := s.createSchema(ctx); err != nil {
		_ = s.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return s, nil
}

// Open opens an existing snapshot and checks its schema version.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	s, err := open(path, false)
	if err != nil {
		return nil, err
	}
	v, err := s.Meta(ctx, MetaSchemaVersion)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("store: %s is not an Ex Machina snapshot: %w", path, err)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < MinSchemaVersion || n > SchemaVersion {
		_ = s.Close()
		return nil, fmt.Errorf("%w: file has %q, this build reads %d to %d", ErrSchemaVersion, v, MinSchemaVersion, SchemaVersion)
	}
	s.schema = n
	return s, nil
}

func open(path string, created bool) (*Store, error) {
	// journal_mode=MEMORY keeps tenant data out of side files whose
	// permissions we don't control.
	dsn := "file:" + path + "?_pragma=journal_mode(MEMORY)&_pragma=foreign_keys(0)"
	if created {
		// A new snapshot is written in many small transactions. Syncing
		// each one took 70% of a 100,000-device collection
		// (docs/performance.md). A snapshot interrupted part way is
		// incomplete whether or not its pages reached the disk, so the
		// file is synced once, on Close.
		dsn += "&_pragma=synchronous(OFF)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	return &Store{db: db, path: path, created: created}, nil
}

// Close closes the file. A snapshot made by Create is synced to disk first.
// Callers must check its error: for a new snapshot it is the only place a
// failed write to disk shows up. Close is safe to call again; later calls
// do nothing and return nil.
func (s *Store) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("store: close %s: %w", s.path, err)
	}
	if !s.created {
		return nil
	}
	f, err := os.OpenFile(s.path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("store: sync %s: %w", s.path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("store: sync %s: %w", s.path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("store: sync %s: %w", s.path, err)
	}
	return nil
}

// Path returns the snapshot file path.
func (s *Store) Path() string { return s.path }

func (s *Store) createSchema(ctx context.Context) error {
	stmts := []string{`CREATE TABLE meta (key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL)`}
	for _, td := range tables() {
		var cols, pks []string
		for _, c := range td.cols {
			typ := "TEXT"
			if c.kind == colBool || c.kind == colInt {
				typ = "INTEGER"
			}
			cols = append(cols, fmt.Sprintf("%s %s NOT NULL", c.name, typ))
			if c.pk {
				pks = append(pks, c.name)
			}
		}
		stmts = append(stmts, fmt.Sprintf("CREATE TABLE %s (%s, PRIMARY KEY (%s))",
			td.name, strings.Join(cols, ", "), strings.Join(pks, ", ")))
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range stmts {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("store: create schema: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)`, MetaSchemaVersion, strconv.Itoa(SchemaVersion)); err != nil {
		return fmt.Errorf("store: write schema version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit schema: %w", err)
	}
	return nil
}

// SetMeta writes a metadata value.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("store: set meta %s: %w", key, err)
	}
	return nil
}

// Meta reads a metadata value.
func (s *Store) Meta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return "", fmt.Errorf("store: meta %s: %w", key, err)
	}
	return v, nil
}

// tableFor finds the table holding records of type t.
func tableFor(t reflect.Type) (tableDef, bool) {
	for _, td := range tables() {
		if td.elem == t {
			return td, true
		}
	}
	return tableDef{}, false
}

// Insert writes records in one transaction. All records must be values of
// record types from this package (for example store.User), possibly of
// several types. A duplicate primary key is an error.
func (s *Store) Insert(ctx context.Context, records ...any) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmts := map[string]*sql.Stmt{}
	defer func() {
		for _, st := range stmts {
			_ = st.Close()
		}
	}()
	for _, r := range records {
		rv := reflect.ValueOf(r)
		td, ok := tableFor(rv.Type())
		if !ok {
			return fmt.Errorf("store: %T is not a record type", r)
		}
		stmt, ok := stmts[td.name]
		if !ok {
			names := make([]string, len(td.cols))
			marks := make([]string, len(td.cols))
			for i, c := range td.cols {
				names[i], marks[i] = c.name, "?"
			}
			q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", td.name, strings.Join(names, ", "), strings.Join(marks, ", ")) //nolint:gosec // table and column names come from Go struct tags, not input
			stmt, err = tx.PrepareContext(ctx, q)
			if err != nil {
				return fmt.Errorf("store: prepare %s: %w", td.name, err)
			}
			stmts[td.name] = stmt
		}
		if _, err := stmt.ExecContext(ctx, td.rowValues(rv)...); err != nil {
			return fmt.Errorf("store: insert into %s: %w", td.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// WriteSnapshot inserts every record of snap.
func (s *Store) WriteSnapshot(ctx context.Context, snap *Snapshot) error {
	var all []any
	sv := reflect.ValueOf(snap).Elem()
	for _, td := range tables() {
		rows := sv.Field(td.field)
		for i := 0; i < rows.Len(); i++ {
			all = append(all, rows.Index(i).Interface())
		}
	}
	return s.Insert(ctx, all...)
}

// Load reads the whole snapshot into memory.
func (s *Store) Load(ctx context.Context) (*Snapshot, error) {
	snap := &Snapshot{Schema: s.schema}
	sv := reflect.ValueOf(snap).Elem()
	for _, td := range tables() {
		if td.since > snap.schema() {
			continue
		}
		if err := s.loadTable(ctx, td, sv.Field(td.field)); err != nil {
			return nil, err
		}
	}
	return snap, nil
}

// CollectorRuns reads only the collector status records (with each
// collector's Graph API version), without loading the whole snapshot.
func (s *Store) CollectorRuns(ctx context.Context) ([]CollectorRun, error) {
	var out []CollectorRun
	for _, td := range tables() {
		if td.name == "collector_runs" {
			if err := s.loadTable(ctx, td, reflect.ValueOf(&out).Elem()); err != nil {
				return nil, err
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("store: no collector_runs table")
}

func (s *Store) loadTable(ctx context.Context, td tableDef, dst reflect.Value) error {
	names := make([]string, len(td.cols))
	for i, c := range td.cols {
		names[i] = c.name
	}
	q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(names, ", "), td.name) //nolint:gosec // identifiers come from Go struct tags
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return fmt.Errorf("store: read %s: %w", td.name, err)
	}
	defer rows.Close()
	for rows.Next() {
		scan := make([]any, len(td.cols))
		strs := make([]string, len(td.cols))
		ints := make([]int64, len(td.cols))
		for i, c := range td.cols {
			if c.kind == colBool || c.kind == colInt {
				scan[i] = &ints[i]
			} else {
				scan[i] = &strs[i]
			}
		}
		if err := rows.Scan(scan...); err != nil {
			return fmt.Errorf("store: scan %s: %w", td.name, err)
		}
		rec := reflect.New(td.elem).Elem()
		for i, c := range td.cols {
			f := rec.Field(c.field)
			switch c.kind {
			case colString:
				f.SetString(strs[i])
			case colBool:
				f.SetBool(ints[i] != 0)
			case colInt:
				f.SetInt(ints[i])
			case colStrings:
				var ss []string
				if err := json.Unmarshal([]byte(strs[i]), &ss); err != nil {
					return fmt.Errorf("store: %s.%s: %w", td.name, c.name, err)
				}
				if len(ss) == 0 {
					ss = nil
				}
				f.Set(reflect.ValueOf(ss))
			}
		}
		dst.Set(reflect.Append(dst, rec))
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read %s: %w", td.name, err)
	}
	return nil
}

// Hash loads the snapshot and returns its content hash.
func (s *Store) Hash(ctx context.Context) (string, error) {
	snap, err := s.Load(ctx)
	if err != nil {
		return "", err
	}
	return snap.Hash(), nil
}

// Seal computes the content hash and stores it in metadata. Call it once
// collection has finished.
func (s *Store) Seal(ctx context.Context) (string, error) {
	h, err := s.Hash(ctx)
	if err != nil {
		return "", err
	}
	return h, s.SetMeta(ctx, MetaContentHash, h)
}
