package devinsession

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"
)

// Devin stores created_at and last_activity_at as whole seconds. Multiplying a
// seconds value that does not fit in milliseconds wraps, and some of those
// products land on a positive millisecond that looks like a real time.
func TestUnixSecondsMSRejectsOverflow(t *testing.T) {
	// 18446744073709552 * 1000 wraps to 384.
	overflow := int64(18446744073709552)
	if got := unixSecondsMS(sql.NullInt64{Int64: overflow, Valid: true}); got != 0 {
		t.Fatalf("unixSecondsMS(%d) = %d, want 0", overflow, got)
	}
	if got := unixSecondsMS(sql.NullInt64{Int64: math.MaxInt64, Valid: true}); got != 0 {
		t.Fatalf("unixSecondsMS(MaxInt64) = %d, want 0", got)
	}
	if got := unixSecondsMS(sql.NullInt64{Int64: 1700000000, Valid: true}); got != 1700000000000 {
		t.Fatalf("unixSecondsMS(1700000000) = %d, want 1700000000000", got)
	}
	if got := unixSecondsMS(sql.NullInt64{Int64: math.MaxInt64 / 1000, Valid: true}); got != (math.MaxInt64/1000)*1000 {
		t.Fatalf("largest seconds that fit = %d", got)
	}
	if got := unixSecondsMS(sql.NullInt64{}); got != 0 {
		t.Fatalf("missing seconds = %d, want 0", got)
	}
}

func TestListSessionsDropsOverflowingCreatedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.db")
	db := openFixtureDB(t, path)
	addSession(t, db, "overflow", map[string]interface{}{
		"created_at":       int64(18446744073709552),
		"last_activity_at": int64(1700000000),
	})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sessions, err := store.ListSessions()
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	if sessions[0].CreatedAtMS != 0 {
		t.Fatalf("CreatedAtMS = %d, want 0 for a seconds value that overflows milliseconds", sessions[0].CreatedAtMS)
	}
	if sessions[0].LastActivityAtMS != 1700000000000 {
		t.Fatalf("LastActivityAtMS = %d, want 1700000000000", sessions[0].LastActivityAtMS)
	}
}
