package sqlite

import (
	"context"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulnertrack/kite-collector/internal/model"
	"github.com/vulnertrack/kite-collector/internal/store"
)

// Ensure store import is used.
var _ store.MachineFilter

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return key
}

func TestNewEncrypted_FreshDatabase(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	require.NotNil(t, es)

	require.NoError(t, es.Migrate(context.Background()))
	require.NoError(t, es.Close())

	// After close, the encrypted file should exist.
	_, err = os.Stat(encPath)
	require.NoError(t, err)

	// Encrypted file should not start with SQLite header.
	encrypted, err := IsEncrypted(encPath)
	require.NoError(t, err)
	assert.True(t, encrypted, "closed database file should be encrypted")

	// Plaintext working copy should be removed (check both tmpfs and fallback).
	assert.False(t, fileExists(es.workPath), "working copy should be removed after close")
}

func TestNewEncrypted_ReopenWithSameKey(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	// Create, write data, close.
	es, err := NewEncrypted(encPath, key, "keyring", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))

	ctx := context.Background()
	machine := makeTestMachine("test-host", model.MachineTypeServer)
	_, _, err = es.UpsertMachines(ctx, []model.Machine{machine})
	require.NoError(t, err)
	require.NoError(t, es.Close())

	// Reopen with same key — data should survive.
	es2, err := NewEncrypted(encPath, key, "keyring", slog.Default())
	require.NoError(t, err)

	machines, err := es2.ListMachines(ctx, store.MachineFilter{})
	require.NoError(t, err)
	assert.Len(t, machines, 1)
	assert.Equal(t, "test-host", machines[0].Hostname)

	require.NoError(t, es2.Close())
}

func TestNewEncrypted_ReopenWithWrongKeyFails(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key1 := testKey(t)
	key2 := testKey(t)

	// Create and close with key1.
	es, err := NewEncrypted(encPath, key1, "tpm", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))
	require.NoError(t, es.Close())

	// Reopen with key2 — should fail, and must not mistake the healthy
	// database for a corrupt one and move it aside.
	before, err := os.ReadFile(encPath)
	require.NoError(t, err)
	_, err = NewEncrypted(encPath, key2, "tpm", slog.Default())
	require.ErrorIs(t, err, ErrDatabaseKeyMismatch)
	after, err := os.ReadFile(encPath)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	assert.Empty(t, QuarantinedBackups(encPath))
}

func TestNewEncrypted_RejectsInvalidKeyLength(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")

	_, err := NewEncrypted(encPath, []byte("too-short"), "tpm", slog.Default())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "32 bytes")
}

func TestNewEncrypted_MigratesUnencryptedDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	// Create a plain unencrypted SQLite database first.
	plain, err := New(dbPath)
	require.NoError(t, err)
	require.NoError(t, plain.Migrate(context.Background()))

	ctx := context.Background()
	machine := makeTestMachine("pre-existing", model.MachineTypeWorkstation)
	_, _, err = plain.UpsertMachines(ctx, []model.Machine{machine})
	require.NoError(t, err)
	require.NoError(t, plain.Close())

	// Confirm it's unencrypted.
	encrypted, err := IsEncrypted(dbPath)
	require.NoError(t, err)
	assert.False(t, encrypted)

	// Open with encryption — should migrate automatically.
	es, err := NewEncrypted(dbPath, key, "keyring", slog.Default())
	require.NoError(t, err)

	machines, err := es.ListMachines(ctx, store.MachineFilter{})
	require.NoError(t, err)
	assert.Len(t, machines, 1)
	assert.Equal(t, "pre-existing", machines[0].Hostname)

	require.NoError(t, es.Close())

	// After close, the file should now be encrypted.
	encrypted, err = IsEncrypted(dbPath)
	require.NoError(t, err)
	assert.True(t, encrypted)
}

func TestNewEncrypted_MultipleWriteCloseCycles(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)
	ctx := context.Background()

	// Cycle 1: create + write.
	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(ctx))
	machine1 := makeTestMachine("host-1", model.MachineTypeServer)
	_, _, err = es.UpsertMachines(ctx, []model.Machine{machine1})
	require.NoError(t, err)
	require.NoError(t, es.Close())

	// Cycle 2: reopen + write more.
	es, err = NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	machine2 := makeTestMachine("host-2", model.MachineTypeContainer)
	_, _, err = es.UpsertMachines(ctx, []model.Machine{machine2})
	require.NoError(t, err)
	require.NoError(t, es.Close())

	// Cycle 3: reopen + verify both machines present.
	es, err = NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	machines, err := es.ListMachines(ctx, store.MachineFilter{})
	require.NoError(t, err)
	assert.Len(t, machines, 2)
	require.NoError(t, es.Close())
}

func TestNewEncrypted_FileBackendWarnsButWorks(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	// file backend should work — just emits a warning.
	es, err := NewEncrypted(encPath, key, "file", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))
	require.NoError(t, es.Close())
}

func TestNewEncrypted_WorkingCopyOnRAMDisk(t *testing.T) {
	if ramDirAvailable() == "" {
		t.Skip("no RAM-backed directory available")
	}

	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))

	assert.True(t, es.UseRAMDisk(), "working copy should be on RAM disk")

	// Working copy must NOT be in the same directory as the encrypted file.
	assert.NotEqual(t, filepath.Dir(es.workPath), filepath.Dir(encPath),
		"working copy should not be alongside encrypted file")

	// Working copy must exist while open.
	assert.True(t, fileExists(es.workPath),
		"working copy should exist on RAM disk during operation")

	require.NoError(t, es.Close())

	// After close: RAM disk copy removed, persistent file encrypted.
	assert.False(t, fileExists(es.workPath),
		"RAM disk working copy should be removed after close")
	encrypted, err := IsEncrypted(encPath)
	require.NoError(t, err)
	assert.True(t, encrypted)
}

func TestNewEncrypted_NoPersistentPlaintextDuringOperation(t *testing.T) {
	if ramDirAvailable() == "" {
		t.Skip("no RAM-backed directory available")
	}

	dir := t.TempDir()
	encPath := filepath.Join(dir, "kite.db")
	key := testKey(t)

	es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
	require.NoError(t, err)
	require.NoError(t, es.Migrate(context.Background()))

	ctx := context.Background()
	machine := makeTestMachine("sensitive-host", model.MachineTypeServer)
	_, _, err = es.UpsertMachines(ctx, []model.Machine{machine})
	require.NoError(t, err)

	// When RAM disk is active, no .work files should exist on persistent storage.
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if strings.HasSuffix(e.Name(), ".work") ||
			strings.HasSuffix(e.Name(), ".work-wal") ||
			strings.HasSuffix(e.Name(), ".work-shm") {
			t.Errorf("plaintext working file %q on persistent disk while RAM disk is active", p)
		}
	}

	require.NoError(t, es.Close())
}

func TestRAMDirAvailable(t *testing.T) {
	// Just verify it returns without panicking on any OS.
	result := ramDirAvailable()
	if runtime.GOOS == "linux" {
		// On Linux with /dev/shm, should typically find one.
		if _, err := os.Stat("/dev/shm"); err == nil {
			assert.NotEmpty(t, result, "Linux with /dev/shm should detect RAM dir")
		}
	}
	t.Logf("ramDirAvailable() = %q (os=%s)", result, runtime.GOOS)
}

func TestWorkingPath_NamespacesPerEncryptedFile(t *testing.T) {
	logger := slog.Default()

	p1, _ := workingPath("/tmp/kite-a/agent.db", logger)
	p2, _ := workingPath("/tmp/kite-b/agent.db", logger)

	assert.NotEqual(t, p1, p2,
		"different encPaths must yield different workPaths to avoid collisions")

	// Both should share the same /<base>/kite-collector/ prefix —
	// only the per-instance namespace dir differs.
	parent1 := filepath.Dir(filepath.Dir(p1)) // strip <nsHash>/<file>
	parent2 := filepath.Dir(filepath.Dir(p2))
	assert.Equal(t, parent1, parent2,
		"both workPaths must live under the same kite-collector base dir")
	assert.Equal(t, "kite-collector", filepath.Base(parent1),
		"parent of namespaced dir must be 'kite-collector'")

	// Cleanup the dirs created by the test calls (best-effort).
	_ = os.RemoveAll(filepath.Dir(p1))
	_ = os.RemoveAll(filepath.Dir(p2))
}

func TestWorkingPath_StableForSameEncryptedFile(t *testing.T) {
	logger := slog.Default()

	p1, _ := workingPath("/tmp/kite-stable/agent.db", logger)
	p2, _ := workingPath("/tmp/kite-stable/agent.db", logger)

	assert.Equal(t, p1, p2,
		"workingPath must be deterministic for the same encPath")

	_ = os.RemoveAll(filepath.Dir(p1))
}

func TestEncryptedStore_ConcurrentInstancesDoNotCollide(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	encPathA := filepath.Join(dirA, "kite.db")
	encPathB := filepath.Join(dirB, "kite.db")
	keyA := testKey(t)
	keyB := testKey(t)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	run := func(encPath string, key []byte, hostname string) {
		defer wg.Done()
		ctx := context.Background()

		es, err := NewEncrypted(encPath, key, "tpm", slog.Default())
		if err != nil {
			errCh <- err
			return
		}
		if err := es.Migrate(ctx); err != nil {
			errCh <- err
			return
		}
		// A few writes to exercise WAL/SHM activity concurrently.
		for range 5 {
			a := makeTestMachine(hostname, model.MachineTypeServer)
			if _, _, err := es.UpsertMachines(ctx, []model.Machine{a}); err != nil {
				errCh <- err
				return
			}
		}
		if err := es.Close(); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}

	wg.Add(2)
	go run(encPathA, keyA, "host-a")
	go run(encPathB, keyB, "host-b")
	wg.Wait()
	close(errCh)

	for err := range errCh {
		require.NoError(t, err, "concurrent EncryptedStore instances must not collide")
	}

	// Verify both DBs round-trip correctly.
	for _, tc := range []struct {
		encPath  string
		hostname string
		key      []byte
	}{
		{encPathA, "host-a", keyA},
		{encPathB, "host-b", keyB},
	} {
		ctx := context.Background()
		es, err := NewEncrypted(tc.encPath, tc.key, "tpm", slog.Default())
		require.NoError(t, err)
		machines, err := es.ListMachines(ctx, store.MachineFilter{})
		require.NoError(t, err)
		require.NotEmpty(t, machines)
		assert.Equal(t, tc.hostname, machines[0].Hostname)
		require.NoError(t, es.Close())
	}
}

// makeTestMachine creates a minimal machine for testing.
func makeTestMachine(hostname string, machineType model.MachineType) model.Machine {
	now := time.Now().UTC().Truncate(time.Second)
	a := model.Machine{
		ID:              uuid.Must(uuid.NewV7()),
		Hostname:        hostname,
		MachineType:     machineType,
		IsAuthorized:    model.AuthorizationUnknown,
		IsManaged:       model.ManagedUnknown,
		DiscoverySource: "test",
		FirstSeenAt:     now,
		LastSeenAt:      now,
	}
	a.ComputeNaturalKey()
	return a
}
