package sqlite

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	moderncsqlite "modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"
)

// keepQuarantined bounds how many corrupt databases are kept beside the
// live one, so a failing disk that corrupts every new copy cannot fill it.
const keepQuarantined = 3

// errCorruptDatabase marks an open failure that proves the database itself
// is damaged, as opposed to an I/O, permission, or key problem. Only these
// failures move the database aside.
var errCorruptDatabase = errors.New("database is corrupt")

// ErrDatabaseKeyMismatch reports that the at-rest database was encrypted
// with a different storage key than the one this process derived, which
// means the agent identity it loaded is not the one that wrote the
// database. The file is intact and is never moved aside for this.
var ErrDatabaseKeyMismatch = errors.New("database was encrypted with a different storage key")

// keyIDPath is the sidecar recording which storage key encrypts encPath.
// AES-GCM cannot tell a damaged file from one sealed under another key,
// so without it a misconfigured identity directory would look exactly
// like corruption and get a healthy database moved aside.
func keyIDPath(encPath string) string { return encPath + ".keyid" }

// keyID names a storage key without revealing it.
func keyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("kite-collector at-rest key id v1"))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func readKeyID(encPath string) (string, error) {
	data, err := os.ReadFile(keyIDPath(encPath)) // #nosec G304,G703 -- derived from the configured db path
	if err != nil {
		return "", fmt.Errorf("read key id: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// recordKeyID notes the key that encrypts encPath from now on. A failure
// only costs the ability to tell corruption from a key mismatch later.
func recordKeyID(encPath string, key []byte, logger *slog.Logger) {
	id := keyID(key)
	if recorded, err := readKeyID(encPath); err == nil && recorded == id {
		return
	}
	if err := writeFileAtomic(keyIDPath(encPath), []byte(id+"\n"), 0o600); err != nil {
		logger.Warn("could not record the database's key id; a later decrypt failure will not be recovered automatically",
			"code", string(LogCodeEncryptedKeyIDWriteFailed),
			"path", keyIDPath(encPath),
			"error", err)
	}
}

// classifyDecryptFailure decides what a failed decrypt of encPath means.
// With the recorded key id matching this key, the file is damaged. With a
// different id, the wrong identity is loaded. With no id recorded (a
// database last written before key ids existed), the two cannot be told
// apart and the file stays where it is.
func classifyDecryptFailure(encPath string, key []byte, decryptErr error) error {
	recorded, err := readKeyID(encPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("encrypted store: %w; %s is corrupt or was encrypted by another agent identity, and with no %s recorded it is left in place: restore the identity that wrote it, or move it aside to start a new database",
			decryptErr, encPath, filepath.Base(keyIDPath(encPath)))
	case err != nil:
		return fmt.Errorf("encrypted store: %w; %w", decryptErr, err)
	case recorded != keyID(key):
		return keyMismatch(encPath, recorded, key)
	default:
		return fmt.Errorf("encrypted store: %w: %w", errCorruptDatabase, decryptErr)
	}
}

// checkJoinKey refuses to attach a process holding a different key to a
// working copy another process decrypted: its snapshots would re-encrypt
// the shared database under the wrong key.
func checkJoinKey(encPath string, key []byte) error {
	recorded, err := readKeyID(encPath)
	if err == nil && recorded != keyID(key) {
		return keyMismatch(encPath, recorded, key)
	}
	return nil
}

func keyMismatch(encPath, recorded string, key []byte) error {
	return fmt.Errorf("encrypted store: %w: %s has key id %s, this identity derives %s",
		ErrDatabaseKeyMismatch, encPath, recorded, keyID(key))
}

// isCorruptSQLiteErr reports SQLite's own verdict that a file is damaged
// (SQLITE_CORRUPT) or is not a database at all (SQLITE_NOTADB).
func isCorruptSQLiteErr(err error) bool {
	var se *moderncsqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() & 0xff {
	case sqlitelib.SQLITE_CORRUPT, sqlitelib.SQLITE_NOTADB:
		return true
	default:
		return false
	}
}

// quickCheck runs PRAGMA quick_check, which reads every page and verifies
// the b-tree structure (about 100 ms per 100 MB). Opening succeeds on many
// damaged files; this is what notices before a scan writes into one.
func (s *SQLiteStore) quickCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA quick_check(5)")
	if err != nil {
		return classifyCheckErr(err)
	}
	defer func() { _ = rows.Close() }()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return classifyCheckErr(err)
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return classifyCheckErr(err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: quick_check: %s", errCorruptDatabase, strings.Join(problems, "; "))
	}
	return nil
}

func classifyCheckErr(err error) error {
	if isCorruptSQLiteErr(err) {
		return fmt.Errorf("%w: quick_check: %w", errCorruptDatabase, err)
	}
	return fmt.Errorf("quick_check: %w", err)
}

// quarantineAtRest moves a corrupt database found at open aside and
// returns where it went. A crashed holder's working copy with no at-rest
// file yet is encrypted into the backup instead, so plaintext never lands
// on persistent storage.
func quarantineAtRest(encPath, workPath string, key []byte, logger *slog.Logger) (string, error) {
	if !fileExists(encPath) {
		return quarantineWorkingCopy(encPath, workPath, key, logger)
	}
	backup := quarantinePath(encPath)
	if err := os.Rename(encPath, backup); err != nil { // #nosec G703 -- both derived from the configured db path
		return "", fmt.Errorf("encrypted store: move corrupt database aside: %w", err)
	}
	removeStaleWorkingFiles(workPath)
	pruneQuarantined(encPath, logger)
	return backup, nil
}

// quarantineWorkingCopy encrypts a corrupt working copy into a backup and
// removes it, leaving the at-rest file alone.
func quarantineWorkingCopy(encPath, workPath string, key []byte, logger *slog.Logger) (string, error) {
	backup := quarantinePath(encPath)
	if err := EncryptFile(workPath, backup, key); err != nil {
		return "", fmt.Errorf("encrypted store: back up corrupt working copy: %w", err)
	}
	removeStaleWorkingFiles(workPath)
	pruneQuarantined(encPath, logger)
	return backup, nil
}

func quarantinePath(encPath string) string {
	base := encPath + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
	p := base
	for i := 2; fileExists(p); i++ {
		p = base + "-" + strconv.Itoa(i)
	}
	return p
}

// QuarantinedBackups lists the corrupt databases moved aside from encPath,
// oldest first.
func QuarantinedBackups(encPath string) []string {
	entries, err := os.ReadDir(filepath.Dir(encPath))
	if err != nil {
		return nil
	}
	prefix := filepath.Base(encPath) + ".corrupt-"
	var backups []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			backups = append(backups, filepath.Join(filepath.Dir(encPath), e.Name()))
		}
	}
	sort.Strings(backups)
	return backups
}

func pruneQuarantined(encPath string, logger *slog.Logger) {
	backups := QuarantinedBackups(encPath)
	for len(backups) > keepQuarantined {
		old := backups[0]
		backups = backups[1:]
		if err := os.Remove(old); err != nil { // #nosec G703 -- listed from the db directory
			logger.Warn("could not remove an old corrupt database backup",
				"code", string(LogCodeEncryptedPruneQuarantineFailed),
				"path", old,
				"error", err)
		}
	}
}
