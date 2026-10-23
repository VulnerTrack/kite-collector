package sqlite

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedEncrypted writes an at-rest database holding one machine, with its
// key id recorded, and returns its ciphertext.
func seedEncrypted(t *testing.T, encPath string, key []byte) []byte {
	t.Helper()
	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))
	upsertHost(t, es, "before-corruption")
	require.NoError(t, es.Close())
	raw, err := os.ReadFile(encPath)
	require.NoError(t, err)
	return raw
}

// zeroTailPages wipes the last n pages of a SQLite file. Page 1 and the
// schema stay readable, so the file opens and only a full page scan
// notices.
func zeroTailPages(t *testing.T, path string, n int) {
	t.Helper()
	img, err := os.ReadFile(path)
	require.NoError(t, err)
	const pageSize = 4096
	require.Greater(t, len(img), (n+2)*pageSize, "fixture too small to damage")
	copy(img[len(img)-n*pageSize:], make([]byte, n*pageSize))
	require.NoError(t, os.WriteFile(path, img, 0o600)) // #nosec G703 -- path is a test-local temp path
}

// openRecovered opens encPath expecting the corrupt database to be moved
// aside, and returns the new store plus the single backup.
func openRecovered(t *testing.T, encPath string, key []byte) (*EncryptedStore, string) {
	t.Helper()
	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err, "a corrupt database must not keep the store from opening")
	t.Cleanup(func() { _ = es.Close() })
	backups := QuarantinedBackups(encPath)
	require.Len(t, backups, 1)
	require.NoError(t, es.Migrate(context.Background()))
	assert.Empty(t, machineNames(t, es), "the replacement database starts empty")
	return es, backups[0]
}

func TestNewEncrypted_DamagedCiphertextIsMovedAside(t *testing.T) {
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	raw := seedEncrypted(t, encPath, key)

	raw[len(raw)/2] ^= 0x01
	require.NoError(t, os.WriteFile(encPath, raw, 0o600))

	es, backup := openRecovered(t, encPath, key)
	kept, err := os.ReadFile(backup)
	require.NoError(t, err)
	assert.Equal(t, raw, kept, "the backup is the damaged file, byte for byte")

	upsertHost(t, es, "after-recovery")
	require.NoError(t, es.Close())
	again, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	defer func() { _ = again.Close() }()
	assert.Equal(t, []string{"after-recovery"}, machineNames(t, again))
}

func TestNewEncrypted_TruncatedCiphertextIsMovedAside(t *testing.T) {
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	raw := seedEncrypted(t, encPath, key)
	require.NoError(t, os.WriteFile(encPath, raw[:8], 0o600))

	openRecovered(t, encPath, key)
}

// A valid ciphertext can still carry a damaged database: one encrypted
// back from a working copy that was already corrupt.
func TestNewEncrypted_CorruptDatabaseInsideValidCiphertextIsMovedAside(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	plain := filepath.Join(dir, "plain.db")
	s, err := New(plain)
	require.NoError(t, err)
	_, err = s.db.ExecContext(ctx, `CREATE TABLE filler(id INTEGER PRIMARY KEY, v TEXT);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 4000)
INSERT INTO filler(v) SELECT hex(randomblob(100)) FROM n;`)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	zeroTailPages(t, plain, 10)

	// The damage is invisible to a plain open.
	probe, err := New(plain)
	require.NoError(t, err, "fixture must open; only the integrity check should catch it")
	require.ErrorIs(t, probe.quickCheck(ctx), errCorruptDatabase)
	require.NoError(t, probe.Close())

	require.NoError(t, EncryptFile(plain, encPath, key))
	recordKeyID(encPath, key, slog.Default())

	openRecovered(t, encPath, key)
}

func TestNewEncrypted_UnreadableDatabaseHeaderIsMovedAside(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)
	seedEncrypted(t, encPath, key)

	plain := filepath.Join(dir, "plain.db")
	require.NoError(t, DecryptFile(encPath, plain, key))
	img, err := os.ReadFile(plain)
	require.NoError(t, err)
	// No "SQLite format 3" header: SQLITE_NOTADB.
	copy(img[:100], make([]byte, 100))
	require.NoError(t, os.WriteFile(plain, img, 0o600)) // #nosec G703 -- plain is a test-local temp path
	require.NoError(t, EncryptFile(plain, encPath, key))

	openRecovered(t, encPath, key)
}

// Without a recorded key id a decrypt failure is ambiguous, so the file
// stays where it is and the error says how to proceed.
func TestNewEncrypted_UndecryptableWithoutKeyIDIsLeftInPlace(t *testing.T) {
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	raw := seedEncrypted(t, encPath, key)
	require.NoError(t, os.Remove(keyIDPath(encPath)))
	raw[len(raw)/2] ^= 0x01
	require.NoError(t, os.WriteFile(encPath, raw, 0o600))

	_, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "move it aside to start a new database")
	assert.Empty(t, QuarantinedBackups(encPath))
	kept, err := os.ReadFile(encPath)
	require.NoError(t, err)
	assert.Equal(t, raw, kept)
}

func TestNewEncrypted_TransientReadErrorIsNotCorruption(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files regardless of mode")
	}
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	seedEncrypted(t, encPath, key)
	require.NoError(t, os.Chmod(encPath, 0o000))
	t.Cleanup(func() { _ = os.Chmod(encPath, 0o600) })

	_, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.ErrorIs(t, err, os.ErrPermission)
	assert.Empty(t, QuarantinedBackups(encPath))
}

// A process holding another identity's key must not join, or its
// snapshots would re-encrypt the shared database under the wrong key.
func TestNewEncrypted_JoinerWithDifferentKeyIsRefused(t *testing.T) {
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	svc, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()

	_, err = NewEncrypted(encPath, testKey(t), "tpm", slog.Default())
	require.ErrorIs(t, err, ErrDatabaseKeyMismatch)
}

func TestQuarantine_KeepsTheNewestBackups(t *testing.T) {
	encPath := filepath.Join(t.TempDir(), "kite.db")
	for i := range keepQuarantined + 2 {
		name := fmt.Sprintf("%s.corrupt-2026010%dT000000Z", encPath, i)
		require.NoError(t, os.WriteFile(name, []byte("x"), 0o600))
	}
	require.NoError(t, os.WriteFile(encPath, []byte("damaged"), 0o600))

	backup, err := quarantineAtRest(encPath, encPath+".work", testKey(t), slog.Default())
	require.NoError(t, err)

	backups := QuarantinedBackups(encPath)
	require.Len(t, backups, keepQuarantined)
	assert.Equal(t, backup, backups[len(backups)-1], "the backup just made is the newest")
	assert.NotContains(t, backups, encPath+".corrupt-20260100T000000Z")
	assert.False(t, fileExists(encPath))
}

// A working copy that went bad while open must not be encrypted over the
// last good snapshot.
func TestClose_CorruptWorkingCopyKeepsLastSnapshot(t *testing.T) {
	ctx := context.Background()
	encPath := filepath.Join(t.TempDir(), "kite.db")
	key := testKey(t)
	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	_, err = es.Store.(*SQLiteStore).db.ExecContext(ctx, `CREATE TABLE filler(id INTEGER PRIMARY KEY, v TEXT);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 4000)
INSERT INTO filler(v) SELECT hex(randomblob(100)) FROM n;`)
	require.NoError(t, err)
	require.NoError(t, es.Snapshot(ctx))
	snapshot, err := os.ReadFile(encPath)
	require.NoError(t, err)

	// Drop the cached connection so the next query reads the damaged file.
	inner := es.Store.(*SQLiteStore)
	inner.db.SetMaxIdleConns(0)
	_, err = inner.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	zeroTailPages(t, es.workPath, 10)

	err = es.Close()
	require.ErrorIs(t, err, errCorruptDatabase)
	kept, err := os.ReadFile(encPath)
	require.NoError(t, err)
	assert.Equal(t, snapshot, kept, "the last good snapshot stays at rest")
	assert.Len(t, QuarantinedBackups(encPath), 1)
	assert.False(t, fileExists(es.workPath))
}
