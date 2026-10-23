package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulnertrack/kite-collector/internal/config"
	"github.com/vulnertrack/kite-collector/internal/emitter"
	"github.com/vulnertrack/kite-collector/internal/envelope"
	"github.com/vulnertrack/kite-collector/internal/installer"
	"github.com/vulnertrack/kite-collector/internal/store/sqlite"
)

func checkByName(t *testing.T, checks []doctorCheck, name string) doctorCheck {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not in %+v", name, checks)
	return doctorCheck{}
}

func TestDoctorConfigCheck(t *testing.T) {
	// No file given → built-in defaults pass.
	_, c := doctorConfigCheck("")
	assert.Equal(t, doctorPass, c.Status)
	assert.Contains(t, c.Detail, "built-in defaults")

	// Named file missing → fail (an explicit config that doesn't exist is
	// an operator mistake, not a default).
	_, c = doctorConfigCheck(filepath.Join(t.TempDir(), "nope.yaml"))
	assert.Equal(t, doctorFail, c.Status)

	// Invalid YAML → fail with the parse error surfaced.
	bad := filepath.Join(t.TempDir(), "kite.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("discovery: [not: valid"), 0o600))
	_, c = doctorConfigCheck(bad)
	assert.Equal(t, doctorFail, c.Status)
	assert.NotEmpty(t, c.Detail)
}

func TestDoctorCertificatesCheck(t *testing.T) {
	state := installer.State{}

	// No PEMs at all → warn with the enroll hint (fresh host, not broken).
	c := doctorCertificatesCheck(t.TempDir(), state)
	assert.Equal(t, doctorWarn, c.Status)
	assert.Contains(t, c.Hint, "enroll")

	// Partial enrollment → fail (a half-written cert dir IS broken).
	partial := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(partial, "ca.pem"), []byte("x"), 0o600))
	c = doctorCertificatesCheck(partial, state)
	assert.Equal(t, doctorFail, c.Status)

	// Healthy certs → pass with days-left detail.
	healthy := t.TempDir()
	writeTestEnrollmentPEMs(t, healthy, time.Now().Add(80*24*time.Hour))
	c = doctorCertificatesCheck(healthy, state)
	assert.Equal(t, doctorPass, c.Status)
	assert.Contains(t, c.Detail, "valid until")

	// Expiring soon → warn.
	soon := t.TempDir()
	writeTestEnrollmentPEMs(t, soon, time.Now().Add(5*24*time.Hour))
	c = doctorCertificatesCheck(soon, state)
	assert.Equal(t, doctorWarn, c.Status)

	// Expired → fail with the re-enroll hint.
	expired := t.TempDir()
	writeTestEnrollmentPEMs(t, expired, time.Now().Add(-time.Hour))
	c = doctorCertificatesCheck(expired, state)
	assert.Equal(t, doctorFail, c.Status)
	assert.Contains(t, c.Detail, "EXPIRED")
}

func TestDoctorDatabaseCheck_MissingIsAWarnNotAFailure(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kite.db")
	c := doctorDatabaseCheck(context.Background(), dbPath)
	assert.Equal(t, doctorWarn, c.Status)
	assert.Contains(t, c.Hint, "first scan")
	_, err := os.Stat(dbPath)
	assert.True(t, os.IsNotExist(err), "doctor must be read-only and never create the DB")
}

func TestDoctorDatabaseCheck_ReportsAReplacedCorruptDatabase(t *testing.T) {
	dbPath := seedDiffDB(t, t.TempDir())
	raw, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	raw[len(raw)/2] ^= 0x01
	require.NoError(t, os.WriteFile(dbPath, raw, 0o600)) // #nosec G703 -- dbPath is a test-local temp path

	c := doctorDatabaseCheck(context.Background(), dbPath)
	assert.Equal(t, doctorWarn, c.Status)
	assert.Contains(t, c.Detail, "replaced a corrupt database, kept at "+dbPath+".corrupt-")
	assert.Contains(t, c.Hint, "rebuilds the inventory")
}

func TestDoctorDatabaseCheck_KeyMismatchNamesTheIdentity(t *testing.T) {
	dir := t.TempDir()
	dbPath := seedDiffDB(t, dir)
	// A regenerated identity derives a different storage key.
	require.NoError(t, os.Remove(filepath.Join(dir, "identity.json")))

	c := doctorDatabaseCheck(context.Background(), dbPath)
	assert.Equal(t, doctorFail, c.Status)
	assert.Contains(t, c.Detail, "the identity in "+dir+" did not write it")
	assert.Contains(t, c.Hint, "identity.data_dir")
	assert.Empty(t, sqlite.QuarantinedBackups(dbPath), "an intact database is never moved aside")
}

func TestDoctorConnectivityChecks_PlainHTTPEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/logs" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	checks := doctorConnectivityChecks(srv.URL, t.TempDir(), 3*time.Second, otlpProbeProtection{})
	require.Len(t, checks, 3)
	assert.Equal(t, doctorPass, checkByName(t, checks, "tcp-dial").Status)
	assert.Equal(t, doctorSkip, checkByName(t, checks, "tls-handshake").Status, "no certs → mTLS stage skipped")
	assert.Equal(t, doctorPass, checkByName(t, checks, "otlp-ping").Status)
}

func TestDoctorConnectivityChecks_UnreachableEndpoint(t *testing.T) {
	checks := doctorConnectivityChecks("http://127.0.0.1:1", t.TempDir(), 500*time.Millisecond, otlpProbeProtection{})
	require.Len(t, checks, 3)
	assert.Equal(t, doctorFail, checkByName(t, checks, "tcp-dial").Status)
	assert.Equal(t, doctorSkip, checkByName(t, checks, "tls-handshake").Status)
	assert.Equal(t, doctorSkip, checkByName(t, checks, "otlp-ping").Status)
	assert.Contains(t, checkByName(t, checks, "otlp-ping").Detail, "not reached")
}

func TestRunDoctorChecks_OfflineSkipsNetworkStages(t *testing.T) {
	checks := runDoctorChecks(context.Background(), doctorOptions{
		CertsDir: t.TempDir(),
		DbPath:   filepath.Join(t.TempDir(), "kite.db"),
		Offline:  true,
		Timeout:  time.Second,
	})
	last := checks[len(checks)-1]
	assert.Equal(t, "connectivity", last.Name)
	assert.Equal(t, doctorSkip, last.Status)
	for _, c := range checks {
		assert.NotContains(t, []string{"tcp-dial", "tls-handshake", "otlp-ping"}, c.Name,
			"offline run must not include network stages")
	}
}

func TestCountDoctorFailures(t *testing.T) {
	checks := []doctorCheck{
		{Status: doctorPass}, {Status: doctorWarn}, {Status: doctorSkip}, {Status: doctorFail}, {Status: doctorFail},
	}
	assert.Equal(t, 2, countDoctorFailures(checks))
	assert.Equal(t, 0, countDoctorFailures(checks[:3]), "warn and skip never fail the run")
}

func TestDoctorBinaryDriftCheck(t *testing.T) {
	binDir := t.TempDir()
	certsDir := t.TempDir()
	registered := filepath.Join(binDir, "kite-collector")
	require.NoError(t, os.WriteFile(registered, []byte("service"), 0o755)) //#nosec G306 -- test binary
	opts := installer.Options{BinaryDir: binDir, CertsDir: certsDir}

	// PATH resolves to the same file → pass.
	t.Setenv("PATH", binDir)
	c := doctorBinaryDriftCheck(opts)
	assert.Equal(t, doctorPass, c.Status, "detail: %s", c.Detail)

	// PATH resolves to a different, newer binary → warn with repair hint.
	otherDir := t.TempDir()
	other := filepath.Join(otherDir, "kite-collector")
	require.NoError(t, os.WriteFile(other, []byte("cli, different"), 0o755)) //#nosec G306 -- test binary
	future := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(other, future, future))
	t.Setenv("PATH", otherDir)
	c = doctorBinaryDriftCheck(opts)
	assert.Equal(t, doctorWarn, c.Status)
	assert.Contains(t, c.Detail, "service binary is older")
	assert.Contains(t, c.Hint, "install --repair")

	// The manifest's recorded path is authoritative over the conventional
	// default: point it at the PATH binary and drift disappears.
	require.NoError(t, installer.WriteInstallManifest(opts, installer.InstallManifest{
		BinaryPath: other, Owner: "homebrew",
	}))
	c = doctorBinaryDriftCheck(opts)
	assert.Equal(t, doctorPass, c.Status, "detail: %s", c.Detail)

	// No binary on PATH → skip, never a failure.
	t.Setenv("PATH", t.TempDir())
	c = doctorBinaryDriftCheck(opts)
	assert.Equal(t, doctorSkip, c.Status)
}

func TestRecordDoctorCheckStamp(t *testing.T) {
	ctx := context.Background()
	pass := []doctorCheck{{Name: "tcp-dial", Status: doctorPass}, {Name: "tls-handshake", Status: doctorPass}, {Name: "otlp-ping", Status: doctorPass}}
	fail := []doctorCheck{{Name: "tcp-dial", Status: doctorFail}, {Name: "tls-handshake", Status: doctorSkip}, {Name: "otlp-ping", Status: doctorSkip}}
	skipped := []doctorCheck{{Name: "tcp-dial", Status: doctorPass}, {Name: "tls-handshake", Status: doctorSkip}, {Name: "otlp-ping", Status: doctorSkip}}

	t.Run("missing database is left alone", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "kite.db")
		c := recordDoctorCheckStamp(ctx, dbPath, pass)
		assert.Equal(t, doctorSkip, c.Status)
		_, err := os.Stat(dbPath)
		assert.True(t, os.IsNotExist(err), "doctor must never create the DB")
	})

	// The encrypted store writes its at-rest file on Close, so every step
	// opens, acts, and closes — the way doctor and the service do.
	dbPath := filepath.Join(t.TempDir(), "kite.db")
	withStore := func(fn func(st *sqlite.SQLiteStore)) {
		encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
		require.NoError(t, err)
		require.NoError(t, encStore.Migrate(ctx))
		st, ok := encStore.Store.(*sqlite.SQLiteStore)
		require.True(t, ok)
		fn(st)
		require.NoError(t, encStore.Close())
	}
	identity := func() *sqlite.EnrolledIdentity {
		var id *sqlite.EnrolledIdentity
		withStore(func(st *sqlite.SQLiteStore) {
			got, err := st.GetEnrolledIdentity(ctx)
			require.NoError(t, err)
			id = got
		})
		return id
	}
	withStore(func(*sqlite.SQLiteStore) {})

	t.Run("no identity is not stamped", func(t *testing.T) {
		c := recordDoctorCheckStamp(ctx, dbPath, pass)
		assert.Equal(t, doctorSkip, c.Status)
		assert.Contains(t, c.Detail, "no enrolled identity")
	})

	withStore(func(st *sqlite.SQLiteStore) {
		require.NoError(t, st.UpsertEnrolledIdentity(ctx, sqlite.EnrolledIdentity{
			ApiKeyFingerprint: "fp-doctor",
			ApiKeyWrapped:     []byte("wrapped"),
			LastEnrolledAt:    time.Now().UTC(),
		}))
	})

	t.Run("otlp-ping skipped is not stamped", func(t *testing.T) {
		c := recordDoctorCheckStamp(ctx, dbPath, skipped)
		assert.Equal(t, doctorSkip, c.Status)
		id := identity()
		assert.Nil(t, id.LastCheckPassedAt)
		assert.Nil(t, id.LastCheckFailedAt)
	})

	t.Run("pass stamps last_check_passed_at", func(t *testing.T) {
		c := recordDoctorCheckStamp(ctx, dbPath, pass)
		assert.Equal(t, doctorPass, c.Status)
		id := identity()
		require.NotNil(t, id.LastCheckPassedAt)
		assert.Nil(t, id.LastCheckFailedAt)
	})

	t.Run("fail stamps last_check_failed_at", func(t *testing.T) {
		c := recordDoctorCheckStamp(ctx, dbPath, fail)
		assert.Equal(t, doctorPass, c.Status)
		assert.Contains(t, c.Detail, "(failed)")
		id := identity()
		require.NotNil(t, id.LastCheckFailedAt)
	})
}

// The envelope gateway rejects any /v1/logs body that is not enveloped, so
// the ping passes only when doctor seals it the way the agent would.
func TestDoctorConnectivityChecks_EnvelopedPingReachesGateway(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: k.Public(), KeyID: "gw-1", Algorithm: string(envelope.KeyAlgorithm), Use: "enc",
	}}})
	require.NoError(t, err)

	var mu sync.Mutex
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			_, _ = w.Write(jwks)
		case "/v1/logs":
			mu.Lock()
			seen = r.Header.Clone()
			mu.Unlock()
			if r.Header.Get("Content-Type") != emitter.ContentTypeJOSE {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	certFile, keyFile, _ := writeAgentPEMs(t, t.TempDir())
	cfg := &config.Config{}
	cfg.Streaming.OTLP.TLS = config.TLSConfig{CertFile: certFile, KeyFile: keyFile}
	cfg.Streaming.OTLP.Encryption = config.EncryptionConfig{Enabled: true, ServerJWKURL: srv.URL + "/.well-known/jwks.json"}

	certsDir := t.TempDir() // no agent.pem, so the probe skips mTLS against this plain-HTTP server
	protect := doctorProbeProtection(cfg, certsDir, filepath.Join(t.TempDir(), "kite.db"))
	require.NoError(t, protect.err)

	ping := checkByName(t, doctorConnectivityChecks(srv.URL, certsDir, 3*time.Second, protect), "otlp-ping")
	assert.Equal(t, doctorPass, ping.Status, ping.Detail)
	assert.Contains(t, ping.Detail, string(emitter.ProtectionEnvelope))
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, emitter.ContentTypeJOSE, seen.Get("Content-Type"))
	assert.Equal(t, "gw-1", seen.Get(emitter.HeaderEnvelopeKeyID))
}

func TestDoctorProbeProtection_UnusableConfigFailsPingWithoutCreatingIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{}
	cfg.Streaming.OTLP.Signing = config.SigningConfig{Enabled: true}
	dataDir, certsDir := t.TempDir(), t.TempDir()

	protect := doctorProbeProtection(cfg, certsDir, filepath.Join(dataDir, "kite.db"))
	require.Error(t, protect.err, "no client certificate and no identity to sign with")
	_, err := os.Stat(filepath.Join(dataDir, "identity.json"))
	assert.True(t, os.IsNotExist(err), "doctor must not create an identity")

	ping := checkByName(t, doctorConnectivityChecks(srv.URL, certsDir, 3*time.Second, protect), "otlp-ping")
	assert.Equal(t, doctorFail, ping.Status)
	assert.Contains(t, ping.Detail, "payload protection")
	assert.Contains(t, ping.Hint, "refuses to start")
}
