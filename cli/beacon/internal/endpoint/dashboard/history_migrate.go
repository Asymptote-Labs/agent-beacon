package dashboard

import (
	"strconv"
)

// migrateSchema1 moves a schema-1 store to schema 2, from the store alone: rotation may have
// deleted the files its lines came from.
//
// A schema-1 store kept each line the repeat filter kept as an events row, with its line, and each
// line it set aside in call_lines. Both become reports, in the order they were read: by file, in
// the order the store first stored a line of it, and by offset within a file. A file whose every
// line was set aside goes after the files the store kept lines of, by the order it set them aside.
// Each events row keeps its record ID and becomes the row of the phase its line starts, under the
// ID of that line's report; then the rebuild places every report into its phase under the current
// rules.
//
// It runs in one transaction under the store's lock, so a store is migrated whole or not at all,
// and a process that waited for the lock finds it migrated.
func (s *historyStore) migrateSchema1() error {
	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()
	if version, err := s.meta("schema_version"); err != nil {
		return err
	} else if version != "1" {
		return s.ensureSchema()
	}
	if err := s.ensureSchema1RawKeysVersion(); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var asides int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'call_lines'`).Scan(&asides); err != nil {
		return err
	}
	stored := `SELECT source_id, file_key, offset, line_no, line, raw_keys_version FROM events`
	firstStored := `SELECT source_id, file_key, MIN(id) AS first FROM events GROUP BY source_id, file_key`
	if asides > 0 {
		stored += ` UNION ALL SELECT source_id, file_key, offset, NULL, line, 1 FROM call_lines WHERE line IS NOT NULL`
		// call_lines IDs run on from 1 like events IDs do, so a file seen only through its set-aside
		// lines is ordered after every file with a kept line.
		firstStored += ` UNION ALL SELECT source_id, file_key, (SELECT COUNT(*) FROM events) + MIN(id) FROM call_lines
			WHERE line IS NOT NULL AND file_key NOT IN (SELECT file_key FROM events e WHERE e.source_id = call_lines.source_id)
			GROUP BY source_id, file_key`
	}
	stmts := append([]string{}, historyReportsSchema...)
	stmts = append(stmts,
		`CREATE TEMP TABLE migrate_files AS `+firstStored,
		`INSERT OR IGNORE INTO reports (source_id, file_key, offset, line_no, event_row, repeat_key, action_id, kind, call, line, raw_keys_version)
			SELECT x.source_id, x.file_key, x.offset, x.line_no, 0, '', '', '', 0, x.line, x.raw_keys_version
			FROM (`+stored+`) x JOIN temp.migrate_files f ON f.source_id = x.source_id AND f.file_key = x.file_key
			ORDER BY x.source_id, f.first, x.offset`,
		`DROP TABLE temp.migrate_files`,
		`DROP INDEX IF EXISTS events_by_trace`,
		`DROP INDEX IF EXISTS events_idless`,
		`ALTER TABLE events RENAME TO events_schema1`,
	)
	stmts = append(stmts, historyEventsSchema...)
	stmts = append(stmts,
		`INSERT INTO events (id, source_id, record_id, idless, trace_key, seq, event_type, event_id, ts_ns, ord_ts, ord_seq,
				span_id, parent_span_id, otel_trace_id, span_name, hay)
			SELECT r.id, e.source_id, e.record_id, e.idless, e.trace_key, e.seq, e.event_type, e.event_id, e.ts_ns, e.ord_ts, e.ord_seq,
				e.span_id, e.parent_span_id, e.otel_trace_id, e.span_name, e.hay
			FROM events_schema1 e JOIN reports r ON r.source_id = e.source_id AND r.file_key = e.file_key AND r.offset = e.offset`,
		`DROP TABLE events_schema1`,
		`DROP TABLE IF EXISTS call_lines`,
	)
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	if err := rebuildHistoryDerived(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE meta SET value = ? WHERE key = 'schema_version'`, strconv.Itoa(historySchemaVersion)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The old events table's pages are free, and the write-ahead log holds the whole store.
	_, _ = s.db.Exec(`PRAGMA incremental_vacuum`)
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// migrateSchema2 moves a schema-2 store to schema 3, from the store alone. Schema 3 marks the
// reports a token total counts (reports.counts_tokens); the rebuild places every stored report
// again, which sets the mark, and recounts every trace from the marked reports. A store still
// unmarked would recount each trace from only the reports its next catch-up adds.
//
// It runs in one transaction under the store's lock, as migrateSchema1 does.
func (s *historyStore) migrateSchema2() error {
	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()
	if version, err := s.meta("schema_version"); err != nil {
		return err
	} else if version != "2" {
		return s.ensureSchema()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`ALTER TABLE reports ADD COLUMN counts_tokens INTEGER NOT NULL DEFAULT 0`,
		historyTokenReportsIndex,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	if err := rebuildHistoryDerived(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE meta SET value = ? WHERE key = 'schema_version'`, strconv.Itoa(historySchemaVersion)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}
