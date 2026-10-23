package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/kardianos/service"
	"github.com/spf13/cobra"

	"github.com/vulnertrack/kite-collector/api/rest"
	"github.com/vulnertrack/kite-collector/internal/autodiscovery"
	"github.com/vulnertrack/kite-collector/internal/classifier"
	"github.com/vulnertrack/kite-collector/internal/config"
	"github.com/vulnertrack/kite-collector/internal/dashboard"
	"github.com/vulnertrack/kite-collector/internal/dedup"
	"github.com/vulnertrack/kite-collector/internal/discovery"
	"github.com/vulnertrack/kite-collector/internal/discovery/agent"
	"github.com/vulnertrack/kite-collector/internal/discovery/cloud"
	storagedisc "github.com/vulnertrack/kite-collector/internal/discovery/cloud/storage"
	"github.com/vulnertrack/kite-collector/internal/discovery/cmdb"
	codedisc "github.com/vulnertrack/kite-collector/internal/discovery/code"
	dockerdisc "github.com/vulnertrack/kite-collector/internal/discovery/docker"
	entradisc "github.com/vulnertrack/kite-collector/internal/discovery/entra"
	lldpdisc "github.com/vulnertrack/kite-collector/internal/discovery/lan/lldp"
	mdnsdisc "github.com/vulnertrack/kite-collector/internal/discovery/lan/mdns"
	netbiosdisc "github.com/vulnertrack/kite-collector/internal/discovery/lan/netbios"
	ssdpdisc "github.com/vulnertrack/kite-collector/internal/discovery/lan/ssdp"
	wsddisc "github.com/vulnertrack/kite-collector/internal/discovery/lan/wsdiscovery"
	ldapdisc "github.com/vulnertrack/kite-collector/internal/discovery/ldap"
	"github.com/vulnertrack/kite-collector/internal/discovery/mdm"
	"github.com/vulnertrack/kite-collector/internal/discovery/network"
	"github.com/vulnertrack/kite-collector/internal/discovery/network/servicefp"
	osquerydisc "github.com/vulnertrack/kite-collector/internal/discovery/osquery"
	"github.com/vulnertrack/kite-collector/internal/discovery/paas"
	"github.com/vulnertrack/kite-collector/internal/discovery/proxmox"
	"github.com/vulnertrack/kite-collector/internal/discovery/snmp"
	"github.com/vulnertrack/kite-collector/internal/discovery/unifi"
	vpndisc "github.com/vulnertrack/kite-collector/internal/discovery/vpn"
	"github.com/vulnertrack/kite-collector/internal/discovery/vps"
	wazuhdisc "github.com/vulnertrack/kite-collector/internal/discovery/wazuh"
	"github.com/vulnertrack/kite-collector/internal/emitter"
	"github.com/vulnertrack/kite-collector/internal/endpoint"
	"github.com/vulnertrack/kite-collector/internal/engine"
	"github.com/vulnertrack/kite-collector/internal/enrollment"
	"github.com/vulnertrack/kite-collector/internal/envelope"
	kiteerrors "github.com/vulnertrack/kite-collector/internal/errors"
	hostlisteners "github.com/vulnertrack/kite-collector/internal/hostlisteners"
	hostvolumes "github.com/vulnertrack/kite-collector/internal/hostvolumes"
	"github.com/vulnertrack/kite-collector/internal/identity"
	"github.com/vulnertrack/kite-collector/internal/installer"
	memoryseries "github.com/vulnertrack/kite-collector/internal/memoryseries"
	"github.com/vulnertrack/kite-collector/internal/model"
	"github.com/vulnertrack/kite-collector/internal/osutil"
	"github.com/vulnertrack/kite-collector/internal/plural"
	"github.com/vulnertrack/kite-collector/internal/policy"
	"github.com/vulnertrack/kite-collector/internal/safety"
	"github.com/vulnertrack/kite-collector/internal/scan"
	"github.com/vulnertrack/kite-collector/internal/secretstore"
	"github.com/vulnertrack/kite-collector/internal/store"
	"github.com/vulnertrack/kite-collector/internal/store/postgres"
	"github.com/vulnertrack/kite-collector/internal/store/sqlite"
	"github.com/vulnertrack/kite-collector/internal/streamctrl"
	"github.com/vulnertrack/kite-collector/internal/telemetry/hostmetrics"
	telresource "github.com/vulnertrack/kite-collector/internal/telemetry/resource"
	"github.com/vulnertrack/kite-collector/internal/timefmt"
	"github.com/vulnertrack/kite-collector/internal/tunnel"
	"github.com/vulnertrack/kite-collector/internal/useragent"
)

// Build-time variables set via ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// ---------------------------------------------------------------------------
// Encrypted SQLite helper
// ---------------------------------------------------------------------------

// openSQLiteStore opens a SQLite database with at-rest encryption.
// It loads (or creates) the agent identity from identityDir, derives an
// AES-256 key via HKDF, and opens an EncryptedStore that keeps the
// decrypted working copy on a RAM-backed filesystem when available.
//
// If identityDir is empty, it defaults to the directory containing dbPath.
func openSQLiteStore(dbPath string, identityCfg config.IdentityConfig) (*sqlite.EncryptedStore, error) {
	dataDir := identityCfg.DataDir
	dbDir := filepath.Dir(dbPath)

	// Use configured identity dir if writable, otherwise fall back to the
	// directory containing the database file. This avoids permission errors
	// when the default /var/lib/kite-collector is not accessible (non-root).
	if dataDir == "" {
		dataDir = dbDir
	} else if err := os.MkdirAll(dataDir, 0o700); err != nil {
		slog.Warn("configured identity data_dir not writable; falling back to db_dir",
			"code", string(LogCodeBootstrapDataDirNotWritable),
			"error", err,
			"configured", dataDir,
			"fallback", dbDir)
		dataDir = dbDir
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create identity dir %s: %w", dataDir, err)
	}

	id, err := identity.LoadOrCreate(dataDir, slog.Default())
	if err != nil {
		return nil, fmt.Errorf("load agent identity: %w", err)
	}

	key, err := id.DeriveStorageKey()
	if err != nil {
		return nil, fmt.Errorf("derive storage key: %w", err)
	}

	backend := identityCfg.KeyBackend
	if backend == "" {
		backend = "auto"
	}

	es, err := sqlite.NewEncrypted(dbPath, key, backend, slog.Default())
	if errors.Is(err, sqlite.ErrDatabaseKeyMismatch) {
		return nil, fmt.Errorf("open encrypted store: %w; the identity in %s did not write it: point identity.data_dir at the identity.json that did", err, dataDir)
	}
	if err != nil {
		return nil, fmt.Errorf("open encrypted store: %w", err)
	}
	return es, nil
}

func openConnectorSecretStore(dbPath string, identityCfg config.IdentityConfig, logger *slog.Logger) (secretstore.Store, error) {
	dataDir := identityCfg.DataDir
	if dataDir == "" {
		dataDir = filepath.Dir(dbPath)
	}
	id, err := identity.LoadOrCreate(dataDir, logger)
	if err != nil {
		return nil, fmt.Errorf("load identity for connector secrets: %w", err)
	}
	key, err := id.DeriveStorageKey()
	if err != nil {
		return nil, fmt.Errorf("derive connector secret key: %w", err)
	}
	store, err := secretstore.NewAuto(dataDir, key, logger)
	if err != nil {
		return nil, fmt.Errorf("open connector secret store: %w", err)
	}
	return store, nil
}

// networkScanner returns a TCP scanner that persists ScanEvent / OpenPort /
// GuardEvent rows to the SQLite store when possible. The scanner package
// uses a narrow EventSink interface (RFC-0124 §5.2) which only the SQLite
// store implements; for non-SQLite backends or unenrolled tooling we fall
// back to the legacy in-memory scanner so audit telemetry is silently
// dropped rather than blocking the discovery run.
func networkScanner(st store.Store, identityDir string) *network.Scanner {
	sqliteStore, ok := st.(*sqlite.SQLiteStore)
	if !ok {
		return network.New()
	}
	var agentID string
	if id, err := identity.LoadOrCreate(identityDir, slog.Default()); err == nil {
		agentID = id.AgentID.String()
	}
	return network.NewWithSink(sqliteStore, agentID)
}

// ---------------------------------------------------------------------------
// Diff types
// ---------------------------------------------------------------------------

// DiffResult holds the outcome of comparing two machine databases.
type DiffResult struct {
	New       []model.Machine
	Removed   []model.Machine
	Changed   []ChangedMachine
	Unchanged []model.Machine
}

// ChangedMachine pairs the before and after state of a modified machine along
// with a list of field names that differ.
type ChangedMachine struct {
	Fields []string // changed field names
	Before model.Machine
	After  model.Machine
}

// ---------------------------------------------------------------------------
// Root command
// ---------------------------------------------------------------------------

// currentStateSummary renders the "what am I running + where are my files +
// am I enrolled" block shown at the foot of `kite-collector --help`. It
// reports the running binary's version/build identity, the install-time
// default locations (installer.DetectDefaults), and detects enrollment by the
// presence of the three enrollment PEMs in the certs dir — os.Stat succeeds
// even when the PEMs themselves are root-only, since only directory traversal
// is needed. It never errors: unknown facts degrade to a shown default.
func currentStateSummary() string {
	opts := installer.DetectDefaults().Options
	certsDir := opts.CertsDir

	enrolled := certsDir != ""
	for _, name := range installer.EnrollmentFiles {
		if _, err := os.Stat(filepath.Join(certsDir, name)); err != nil {
			enrolled = false
			break
		}
	}
	enrollment := "not enrolled — run: kite-collector enroll --certs-dir " + certsDir
	if enrolled {
		enrollment = "enrolled"
	}

	var b strings.Builder
	b.WriteString("Current state:\n")
	fmt.Fprintf(&b, "  version:         %s\n", version)
	fmt.Fprintf(&b, "  build:           commit %s, built %s\n", commit, date)
	fmt.Fprintf(&b, "  config file:     %s (override with --config)\n", "kite-collector.yaml")
	fmt.Fprintf(&b, "  data directory:  %s (enrollment certs + kite.db)\n", certsDir)
	fmt.Fprintf(&b, "  database:        %s\n", opts.DbPath)
	fmt.Fprintf(&b, "  enrollment:      %s", enrollment)
	return b.String()
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "kite-collector",
		Short: "Cybersecurity machine discovery and classification agent",
		Long: fmt.Sprintf(`kite-collector %s (commit %s, built %s)

kite-collector discovers, deduplicates, classifies, and tracks IT machines
on your network. It stores results in a local SQLite database and can emit
lifecycle events for downstream consumption.`, version, commit, date),
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Append the live "current state" block (file locations + enrollment
	// status) to the ROOT help only. Wrapping the help func keeps the probe
	// lazy — it runs when someone reads `kite-collector --help`, never on the
	// hot path of `scan`/`agent`, and subcommand help stays uncluttered.
	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) {
		defaultHelp(c, args)
		if !c.HasParent() {
			_, _ = fmt.Fprintf(c.OutOrStdout(), "\n%s\n", currentStateSummary())
		}
	})

	root.AddCommand(
		newScanCmd(),
		newAgentCmd(),
		newStatusCmd(),
		newDoctorCmd(),
		newStreamCmd(),
		newDiffCmd(),
		newReportCmd(),
		newDiscoverServicesCmd(),
		newStorageFingerprintCmd(),
		newQueryCmd(),
		newDBCmd(),
		newMigrateCmd(),
		newDashboardCmd(),
		newVersionCmd(),
		newErrorCmd(),
		newEnrollCmd(),
		newUnenrollCmd(),
		newEndpointsCmd(),
		newTrustCmd(),
		newCheckOTLPCmd(),
		newFleetCmd(),
		newInstallCmd(),
		newUninstallCmd(),
		newServiceCmd(),
		newIntegrationsCmd(),
	)

	return root
}

// ---------------------------------------------------------------------------
// scan command
// ---------------------------------------------------------------------------

func newScanCmd() *cobra.Command {
	var (
		cfgFile       string
		scope         []string
		output        string
		dbPath        string
		sources       []string
		verbose       bool
		autoDiscovery bool
		detectOnly    bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a machine discovery scan",
		Long: `Execute a full scan cycle: discover machines from enabled sources, deduplicate
against the local database, classify authorization and managed state, evaluate
policy rules, persist results, and emit lifecycle events.

Use --auto to run infrastructure auto-discovery first and enable all ready
sources automatically. Use --detect to only probe for reachable
infrastructure services and report what --auto would enable, without
scanning.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if detectOnly {
				return runDiscoverServices(output, verbose)
			}
			return runScan(cfgFile, scope, output, dbPath, sources, verbose, autoDiscovery)
		},
	}

	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to configuration file")
	cmd.Flags().StringSliceVar(&scope, "scope", nil, "CIDR scopes (overrides config)")
	cmd.Flags().StringVar(&output, "output", "table", "output format: json, csv, table")
	cmd.Flags().StringVar(&dbPath, "db", "./kite.db", "path to SQLite database")
	cmd.Flags().StringSliceVar(&sources, "source", nil, "discovery sources to enable")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	cmd.Flags().BoolVar(&autoDiscovery, "auto", false, "auto-discover infrastructure services and enable ready sources")
	cmd.Flags().BoolVar(&detectOnly, "detect", false, "probe for reachable infrastructure services and exit without scanning")

	return cmd
}

func runScan(cfgFile string, scope []string, output, dbPath string, sources []string, verbose, autoDiscover bool) error {
	// Set up context with signal handling.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Load configuration. Use defaults when the config file is absent.
	var cfg *config.Config
	if _, err := os.Stat(cfgFile); os.IsNotExist(err) {
		c, loadErr := config.Load("")
		if loadErr != nil {
			return fmt.Errorf("load default config: %w", loadErr)
		}
		cfg = c
	} else {
		c, loadErr := config.Load(cfgFile)
		if loadErr != nil {
			return fmt.Errorf("load config %s: %w", cfgFile, loadErr)
		}
		cfg = c
	}

	// Auto-discovery: detect available infrastructure services and enable
	// all ready sources in the config before scanning.
	if autoDiscover {
		discovered := autodiscovery.Run(ctx, autodiscovery.Options{})
		if cfg.Discovery.Sources == nil {
			cfg.Discovery.Sources = make(map[string]config.SourceConfig)
		}
		readyCount := 0
		for _, svc := range discovered {
			if svc.Status != "ready" {
				continue
			}
			src := cfg.Discovery.Sources[svc.Name]
			src.Enabled = true
			if svc.Endpoint != "" {
				src.Endpoint = svc.Endpoint
			}
			cfg.Discovery.Sources[svc.Name] = src
			readyCount++
		}
		_, _ = fmt.Fprintf(os.Stderr, "Auto-discovery: %s found, %d ready and enabled\n",
			plural.Count(len(discovered), "service"), readyCount)
	}

	// --source: enable the named discovery sources on top of the config,
	// the same way --auto enables the ones it detects. The flag used to be
	// parsed and then silently ignored.
	if len(sources) > 0 {
		if cfg.Discovery.Sources == nil {
			cfg.Discovery.Sources = make(map[string]config.SourceConfig)
		}
		for _, name := range sources {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			src := cfg.Discovery.Sources[name]
			src.Enabled = true
			cfg.Discovery.Sources[name] = src
		}
	}

	// Override scope from flag if provided.
	if len(scope) > 0 {
		if cfg.Discovery.Sources == nil {
			cfg.Discovery.Sources = make(map[string]config.SourceConfig)
		}
		netCfg := cfg.Discovery.Sources["network"]
		netCfg.Enabled = true
		netCfg.Scope = scope
		cfg.Discovery.Sources["network"] = netCfg
	}

	// Validate configuration early.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config validation: %w", err)
	}

	// Configure structured logger.
	logLevel := slog.LevelInfo
	if verbose || strings.EqualFold(cfg.LogLevel, "debug") {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	// Ensure data directory exists.
	dataDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir %s: %w", dataDir, err)
	}

	// Open encrypted SQLite store and run migrations.
	encStore, err := openSQLiteStore(dbPath, cfg.Identity)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = encStore.Close() }()
	st := encStore.Store

	if err = st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate store: %w", err)
	}

	// Set up discovery registry.
	registry := discovery.NewRegistry()
	registry.Register(networkScanner(st, dataDir))
	registry.Register(agent.New())
	registry.Register(mdnsdisc.New())
	registry.Register(ssdpdisc.New())
	registry.Register(wsddisc.New())
	registry.Register(lldpdisc.New())
	registry.Register(netbiosdisc.New())
	registry.Register(cloud.NewAWS())
	registry.Register(cloud.NewGCP())
	registry.Register(cloud.NewAzure())
	registry.Register(cloud.NewDNSRoute53())
	registry.Register(cloud.NewDNSCloudflare())
	registry.Register(cloud.NewDNSAzure())
	registry.Register(cloud.NewDNSGCP())
	registry.Register(storagedisc.NewSource())
	registry.Register(mdm.NewJamf())
	registry.Register(mdm.NewIntune())
	registry.Register(mdm.NewSCCM())
	registry.Register(cmdb.NewServiceNow())
	registry.Register(cmdb.NewNetBox())
	registry.Register(mdm.NewWorkspaceOne())
	registry.Register(mdm.NewKandji())
	registry.Register(cmdb.NewDevice42())
	registry.Register(cmdb.NewLansweeper())
	registry.Register(dockerdisc.New())
	registry.Register(osquerydisc.New())
	registry.Register(unifi.New())
	registry.Register(vpndisc.New())
	registry.Register(proxmox.New())
	registry.Register(snmp.New())
	registry.Register(ldapdisc.New())
	registry.Register(entradisc.New())
	registry.Register(vps.NewHetzner())
	registry.Register(vps.NewDigitalOcean())
	registry.Register(vps.NewVultr())
	registry.Register(vps.NewHostinger())
	registry.Register(vps.NewLinode())
	registry.Register(vps.NewScaleway())
	registry.Register(vps.NewOVHcloud())
	registry.Register(vps.NewUpCloud())
	registry.Register(vps.NewKamatera())
	registry.Register(wazuhdisc.New())
	registry.Register(paas.NewHeroku())
	registry.Register(paas.NewRender())
	registry.Register(paas.NewFlyIO())
	registry.Register(paas.NewRailway())
	registry.Register(paas.NewVercel())
	registry.Register(paas.NewCoolify())
	registry.Register(paas.NewCapRover())
	registry.Register(codedisc.New())

	// A mistyped --source name would otherwise enable nothing and say
	// nothing; the registry is the authority on what can be enabled.
	for _, name := range sources {
		if name = strings.TrimSpace(name); name != "" && registry.Get(name) == nil {
			_, _ = fmt.Fprintf(os.Stderr, "Warning: --source %q is not a registered discovery source\n", name)
		}
	}

	// Attach the circuit breaker to the registry, metrics, and (for SQLite) the
	// source_health writer — the production instantiation RFC-0062 shipped but
	// never performed (Finding F2, RFC-0135 R5). Disabled via
	// safety.circuit_breaker.enabled: false.
	if cfg.Safety.CircuitBreaker.Enabled {
		cb := safety.NewCircuitBreaker(safety.CircuitBreakerConfig{
			FailureThreshold: cfg.Safety.CircuitBreaker.FailureThreshold,
			CooldownDuration: cfg.CircuitBreakerCooldown(),
			SuccessThreshold: cfg.Safety.CircuitBreaker.SuccessThreshold,
		})
		if p, ok := st.(safety.HealthPersister); ok {
			cb.SetPersister(p)
		}
		registry.SetCircuitBreaker(cb)
	}
	// Set up deduplicator.
	dd := dedup.New(st)

	// Set up classifier.
	authorizer, err := classifier.NewAuthorizer(
		cfg.Classification.Authorization.AllowlistFile,
		cfg.Classification.Authorization.MatchFields,
	)
	if err != nil {
		return fmt.Errorf("create authorizer: %w", err)
	}
	manager := classifier.NewManager(cfg.Classification.Managed.RequiredControls)
	cls := classifier.New(authorizer, manager)

	// Set up noop emitter.
	em := emitter.NewNoop()

	// Set up policy engine with default rules and configured stale threshold.
	defaultRules := []model.SeverityRule{
		{IsAuthorized: model.AuthorizationUnauthorized, IsManaged: model.ManagedUnmanaged, Severity: model.SeverityCritical},
		{IsAuthorized: model.AuthorizationUnauthorized, Severity: model.SeverityHigh},
		{IsManaged: model.ManagedUnmanaged, Severity: model.SeverityMedium},
	}
	pol := policy.New(defaultRules, cfg.StaleThresholdDuration())

	// Create and run the scan engine.
	eng := engine.New(st, registry, dd, cls, em, pol)

	// Wire identity for heartbeat signing + tamper reconciliation. Reload
	// here is idempotent (LoadOrCreate hits the same identity.json the
	// EncryptedStore used). A failure is non-fatal — the scan still runs,
	// but synthetic-finding observability is disabled for the run.
	identityDir := cfg.Identity.DataDir
	if identityDir == "" {
		identityDir = dataDir
	}
	if scanID, idErr := identity.LoadOrCreate(identityDir, slog.Default()); idErr == nil {
		eng.SetIdentity(scanID)
	} else {
		slog.Warn("identity unavailable for engine; synthetic-finding observability disabled",
			"code", string(LogCodeEngineIdentityUnavailable),
			"error", idErr,
			"identity_dir", identityDir)
	}

	result, err := eng.RunWithOptions(ctx, cfg, engine.RunOptions{
		TriggerSource: "cli",
		TriggeredBy:   currentOSUser(),
	})
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	// Print scan summary to stderr.
	_, _ = fmt.Fprintf(os.Stderr, "\nScan complete: %d total, %d new, %d updated, %d stale, %s, %d software (%s)\n",
		result.TotalMachines, result.NewMachines, result.UpdatedMachines,
		result.StaleMachines, plural.Count(result.EventsEmitted, "event"),
		result.SoftwareCount, plural.Count(result.SoftwareErrors, "error"))

	// Output machine list with software.
	machines, err := st.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return fmt.Errorf("list machines: %w", err)
	}

	type machineWithSoftware struct {
		Software []model.InstalledSoftware `json:"software,omitempty"`
		model.Machine
	}

	enriched := make([]machineWithSoftware, 0, len(machines))
	for _, a := range machines {
		entry := machineWithSoftware{Machine: a}
		sw, swErr := st.ListSoftware(ctx, a.ID)
		if swErr == nil && len(sw) > 0 {
			entry.Software = sw
		}
		enriched = append(enriched, entry)
	}

	switch strings.ToLower(output) {
	case "json":
		return formatJSON(enriched)
	case "csv":
		formatCSV(machines)
	default:
		formatTable(machines)
	}

	return nil
}

// ---------------------------------------------------------------------------
// diff command
// ---------------------------------------------------------------------------

func newDiffCmd() *cobra.Command {
	var (
		output        string
		showUnchanged bool
	)

	cmd := &cobra.Command{
		Use:        "diff <db1> <db2>",
		Deprecated: `scan history lives in the dashboard and the VulnerTrack platform`,
		Short:      "Compare two scan databases",
		Long: `Open two SQLite databases produced by previous scans and compare their
machine inventories. Machines are matched by their natural key (hostname + machine_type).
The output shows new, removed, changed, and optionally unchanged machines.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiff(args[0], args[1], output, showUnchanged)
		},
	}

	cmd.Flags().StringVar(&output, "output", "table", "output format: json, csv, table")
	cmd.Flags().BoolVar(&showUnchanged, "show-unchanged", false, "include unchanged machines in output")

	return cmd
}

func runDiff(db1Path, db2Path, output string, showUnchanged bool) error {
	ctx := context.Background()

	// Open both databases.
	enc1, err := openSQLiteStore(db1Path, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open db1 %s: %w", db1Path, err)
	}
	defer func() { _ = enc1.Close() }()

	enc2, err := openSQLiteStore(db2Path, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open db2 %s: %w", db2Path, err)
	}
	defer func() { _ = enc2.Close() }()

	machines1, err := enc1.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return fmt.Errorf("list machines db1: %w", err)
	}

	machines2, err := enc2.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return fmt.Errorf("list machines db2: %w", err)
	}

	result := computeDiff(machines1, machines2)

	switch strings.ToLower(output) {
	case "json":
		return formatDiffJSON(result, showUnchanged)
	case "csv":
		formatDiffCSV(result, showUnchanged)
	default:
		formatDiffTable(result, showUnchanged)
	}

	return nil
}

// naturalKey builds a comparison key from hostname and machine type.
func naturalKey(a model.Machine) string {
	return a.Hostname + "|" + string(a.MachineType)
}

// computeDiff compares two machine slices by natural key.
func computeDiff(before, after []model.Machine) DiffResult {
	beforeMap := make(map[string]model.Machine, len(before))
	for _, a := range before {
		beforeMap[naturalKey(a)] = a
	}

	afterMap := make(map[string]model.Machine, len(after))
	for _, a := range after {
		afterMap[naturalKey(a)] = a
	}

	var result DiffResult

	// Check for new and changed machines.
	for key, a2 := range afterMap {
		a1, exists := beforeMap[key]
		if !exists {
			result.New = append(result.New, a2)
			continue
		}
		fields := compareMachines(a1, a2)
		if len(fields) > 0 {
			result.Changed = append(result.Changed, ChangedMachine{
				Before: a1,
				After:  a2,
				Fields: fields,
			})
		} else {
			result.Unchanged = append(result.Unchanged, a2)
		}
	}

	// Check for removed machines.
	for key, a1 := range beforeMap {
		if _, exists := afterMap[key]; !exists {
			result.Removed = append(result.Removed, a1)
		}
	}

	return result
}

// compareMachines returns the names of fields that differ between two machines.
func compareMachines(a, b model.Machine) []string {
	var fields []string
	if !a.LastSeenAt.Equal(b.LastSeenAt) {
		fields = append(fields, "LastSeenAt")
	}
	if a.IsAuthorized != b.IsAuthorized {
		fields = append(fields, "IsAuthorized")
	}
	if a.IsManaged != b.IsManaged {
		fields = append(fields, "IsManaged")
	}
	if a.OSVersion != b.OSVersion {
		fields = append(fields, "OSVersion")
	}
	if a.OSFamily != b.OSFamily {
		fields = append(fields, "OSFamily")
	}
	if a.Environment != b.Environment {
		fields = append(fields, "Environment")
	}
	if a.Owner != b.Owner {
		fields = append(fields, "Owner")
	}
	if a.DiscoverySource != b.DiscoverySource {
		fields = append(fields, "DiscoverySource")
	}
	return fields
}

// ---------------------------------------------------------------------------
// Diff output formatters
// ---------------------------------------------------------------------------

func formatDiffJSON(result DiffResult, showUnchanged bool) error {
	out := map[string]any{
		"summary": map[string]int{
			"new":       len(result.New),
			"removed":   len(result.Removed),
			"changed":   len(result.Changed),
			"unchanged": len(result.Unchanged),
		},
		"new":     result.New,
		"removed": result.Removed,
		"changed": result.Changed,
	}
	if showUnchanged {
		out["unchanged"] = result.Unchanged
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encode diff JSON: %w", err)
	}
	return nil
}

func formatDiffTable(result DiffResult, showUnchanged bool) {
	fmt.Printf("Diff Summary\n")
	fmt.Printf("  New:       %d\n", len(result.New))
	fmt.Printf("  Removed:   %d\n", len(result.Removed))
	fmt.Printf("  Changed:   %d\n", len(result.Changed))
	fmt.Printf("  Unchanged: %d\n\n", len(result.Unchanged))

	if len(result.New) > 0 {
		fmt.Println("--- New Machines ---")
		formatTable(result.New)
		fmt.Println()
	}

	if len(result.Removed) > 0 {
		fmt.Println("--- Removed Machines ---")
		formatTable(result.Removed)
		fmt.Println()
	}

	if len(result.Changed) > 0 {
		fmt.Println("--- Changed Machines ---")
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "HOSTNAME\tTYPE\tCHANGED FIELDS")
		for _, c := range result.Changed {
			_, _ = fmt.Fprintf(
				w, "%s\t%s\t%s\n",
				c.After.Hostname,
				c.After.MachineType,
				strings.Join(c.Fields, ", "),
			)
		}
		_ = w.Flush()
		fmt.Println()
	}

	if showUnchanged && len(result.Unchanged) > 0 {
		fmt.Println("--- Unchanged Machines ---")
		formatTable(result.Unchanged)
		fmt.Println()
	}
}

func formatDiffCSV(result DiffResult, showUnchanged bool) {
	w := csv.NewWriter(os.Stdout)
	defer w.Flush()

	_ = w.Write([]string{"status", "hostname", "machine_type", "is_authorized", "is_managed", "os_version", "changed_fields"})

	for _, a := range result.New {
		_ = w.Write([]string{"new", a.Hostname, string(a.MachineType), string(a.IsAuthorized), string(a.IsManaged), a.OSVersion, ""})
	}
	for _, a := range result.Removed {
		_ = w.Write([]string{"removed", a.Hostname, string(a.MachineType), string(a.IsAuthorized), string(a.IsManaged), a.OSVersion, ""})
	}
	for _, c := range result.Changed {
		_ = w.Write([]string{"changed", c.After.Hostname, string(c.After.MachineType), string(c.After.IsAuthorized), string(c.After.IsManaged), c.After.OSVersion, strings.Join(c.Fields, ";")})
	}
	if showUnchanged {
		for _, a := range result.Unchanged {
			_ = w.Write([]string{"unchanged", a.Hostname, string(a.MachineType), string(a.IsAuthorized), string(a.IsManaged), a.OSVersion, ""})
		}
	}
}

// ---------------------------------------------------------------------------
// discover-services command
// ---------------------------------------------------------------------------

func newDiscoverServicesCmd() *cobra.Command {
	var (
		output  string
		verbose bool
	)

	cmd := &cobra.Command{
		Use:        "discover-services",
		Deprecated: `use "kite-collector scan --detect"`,
		Short:      "Detect reachable infrastructure APIs",
		Long: `Probe the local machine and network gateway for known infrastructure services
(Docker, Wazuh, Proxmox, ClickHouse, etc.) and report what was found. This
helps identify which discovery sources can be enabled without manual
configuration.

All probes are read-only: no credentials are sent, no data is written.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiscoverServices(output, verbose)
		},
	}

	cmd.Flags().StringVar(&output, "output", "table", "output format: json, table")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")

	return cmd
}

func runDiscoverServices(output string, verbose bool) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	logLevel := slog.LevelWarn
	if verbose {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	discovered := autodiscovery.Run(ctx, autodiscovery.Options{})

	switch strings.ToLower(output) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(discovered); err != nil {
			return fmt.Errorf("encode autodiscovery JSON: %w", err)
		}
		return nil
	default:
		formatDiscoveredServices(discovered)
	}

	return nil
}

func formatDiscoveredServices(services []autodiscovery.DiscoveredService) {
	fmt.Println()
	fmt.Println("Infrastructure Auto-Discovery")
	fmt.Println("==============================")
	fmt.Println()

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  SERVICE\tENDPOINT\tSTATUS")
	for _, svc := range services {
		_, _ = fmt.Fprintf(w, "  %s\t%s\t%s\n", svc.Name, svc.Endpoint, svc.Status)
	}
	_ = w.Flush()

	ready := 0
	needsCreds := 0
	for _, svc := range services {
		switch svc.Status {
		case "ready":
			ready++
		case "needs_credentials":
			needsCreds++
		}
	}
	fmt.Printf("\n  Ready: %d | Need credentials: %d\n", ready, needsCreds)

	// Print setup hints for services that need credentials.
	// Uses OS-aware env set commands (export / set / $env:).
	hasHints := false
	for _, svc := range services {
		if svc.Status == "needs_credentials" && len(svc.Credentials) > 0 {
			if !hasHints {
				fmt.Println()
				fmt.Println("  To enable all discovered services:")
				fmt.Println()
				hasHints = true
			}
			fmt.Printf("    # %s\n", svc.DisplayName)
			for _, env := range svc.Credentials {
				fmt.Printf("    %s\n", osutil.EnvSetCommand(env, "..."))
			}
			fmt.Println()
		}
	}

	if ready > 0 {
		fmt.Println("  Then run: kite-collector scan --auto")
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// agent command (streaming mode)
// ---------------------------------------------------------------------------

func newAgentCmd() *cobra.Command {
	var (
		stream        bool
		interval      string
		cfgFile       string
		dbPath        string
		verbose       bool
		certsDir      string
		endpoint      string
		dashboardAddr string
	)

	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run continuous machine discovery agent",
		Long: `Start a long-running agent that performs periodic scan cycles and emits
OTLP events to the configured collector endpoint. Use --stream to enable
continuous mode with a configurable scan interval.

When --certs-dir points at enroll certificates, mTLS is enabled automatically
and no config file is required:

  kite-collector agent --stream --certs-dir /var/lib/kite-collector/<agent-code>`,
		RunE: func(cmd *cobra.Command, args []string) error {
			printBrandBanner(cmd.ErrOrStderr(), version, commit)
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return runAgent(ctx, cfgFile, dbPath, interval, certsDir, endpoint, dashboardAddr, verbose, stream, false)
		},
	}

	cmd.Flags().BoolVar(&stream, "stream", false, "enable continuous streaming mode")
	cmd.Flags().StringVar(&interval, "interval", "", "scan interval (overrides config, e.g. 6h)")
	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to configuration file")
	cmd.Flags().StringVar(&dbPath, "db", "kite.db", "path to SQLite database")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	cmd.Flags().StringVar(&certsDir, "certs-dir", defaultKiteDataDir(),
		fmt.Sprintf("directory containing agent.pem, agent-key.pem, ca.pem (e.g. %s/<agent-code>)", defaultKiteDataDir()))
	cmd.Flags().StringVar(&endpoint, "endpoint", "",
		"OTLP endpoint (overrides config, default https://otel.vulnertrack.io)")
	cmd.Flags().StringVar(&dashboardAddr, "dashboard-addr", "",
		"dashboard listen address (default disabled; set e.g. 127.0.0.1:9090 to enable)")

	return cmd
}

// newStreamCmd is a zero-friction alias for "agent --stream".
// Installed by `kite install` as the ExecStart of kite-stream.service.
func newStreamCmd() *cobra.Command {
	var (
		cfgFile  string
		dbPath   string
		interval string
		certsDir string
		endpoint string
		verbose  bool
	)

	cmd := &cobra.Command{
		Use:        "stream",
		Deprecated: `superseded — the installed service runs "service run" and containers run "agent --stream"`,
		Short:      "Start continuous machine discovery (streaming mode)",
		Long: `Start the agent in continuous streaming mode.

Equivalent to 'agent --stream'. All discovered machines are emitted as OTLP
log records to the configured collector on every scan cycle.

When --certs-dir points at enrolled certificates, mTLS is enabled
automatically and no config file is needed:

  kite stream --certs-dir /var/lib/kite-collector/<agent-code>`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return runAgent(ctx, cfgFile, dbPath, interval, certsDir, endpoint, "", verbose, true, false)
		},
	}

	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to configuration file")
	cmd.Flags().StringVar(&dbPath, "db", "kite.db", "path to SQLite database")
	cmd.Flags().StringVar(&interval, "interval", "", "scan interval (e.g. 6h)")
	cmd.Flags().StringVar(&certsDir, "certs-dir", defaultKiteDataDir(),
		fmt.Sprintf("directory with agent.pem, agent-key.pem, ca.pem (e.g. %s/<agent-code>)", defaultKiteDataDir()))
	cmd.Flags().StringVar(&endpoint, "endpoint", "",
		"OTLP endpoint (overrides config, default https://otel.vulnertrack.io)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")

	return cmd
}

func runAgent(ctx context.Context, cfgFile, dbPath, interval, certsDir, endpointOverride, dashboardAddr string, verbose, stream, enableDashboardInstall bool) error {
	runID := uuid.Must(uuid.NewV7()).String()
	dbPath = resolveAgentDBPath(dbPath, certsDir)

	var cfg *config.Config
	if _, err := os.Stat(cfgFile); os.IsNotExist(err) {
		c, loadErr := config.Load("")
		if loadErr != nil {
			return fmt.Errorf("load default config: %w", loadErr)
		}
		cfg = c
	} else {
		c, loadErr := config.Load(cfgFile)
		if loadErr != nil {
			return fmt.Errorf("load config %s: %w", cfgFile, loadErr)
		}
		cfg = c
	}

	// Apply flag overrides — these take precedence over config file values.
	if endpointOverride != "" {
		cfg.Streaming.OTLP.Endpoint = endpointOverride
	}
	useEnrolledTLS(&cfg.Streaming.OTLP, certsDir)

	// Validate configuration early.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config validation: %w", err)
	}

	logLevel := slog.LevelInfo
	if verbose || strings.EqualFold(cfg.LogLevel, "debug") {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel})).With("run_id", runID)
	slog.SetDefault(logger)

	// PKI agent lifecycle uses the already-public HTTPS/443 endpoint. It
	// deliberately starts even before enrollment: once OAuth stores the
	// certificate files, the next heartbeat discovers them without requiring
	// an agent restart. No additional public gRPC port is required.
	if strings.TrimSpace(certsDir) != "" {
		pkiClient := enrollment.NewClient(logger)
		go pkiClient.RunHTTPSLifecycle(ctx, certsDir)
	}

	// Start tunnel if configured. When healthy, the tunnel rewrites endpoint
	// addresses to route through localhost:local_port transparently.
	var tunnelMgr *tunnel.Manager
	if cfg.Connectivity.Tunnel.Enabled {
		if cfg.Connectivity.Tunnel.LocalPort < 0 || cfg.Connectivity.Tunnel.LocalPort > 65535 {
			return fmt.Errorf("tunnel local_port %d out of valid range 0-65535", cfg.Connectivity.Tunnel.LocalPort)
		}
		tunnelMgr = tunnel.NewManager(tunnel.ManagerConfig{
			Enabled:      true,
			Provider:     tunnel.ProviderName(cfg.Connectivity.Tunnel.Provider),
			Target:       cfg.Connectivity.Tunnel.Target,
			LocalPort:    uint16(cfg.Connectivity.Tunnel.LocalPort), //#nosec G115 -- bounds checked above
			AuthTokenEnv: cfg.Connectivity.Tunnel.AuthTokenEnv,
			RestartMax:   cfg.Connectivity.Tunnel.RestartMax,
			BackoffBase:  cfg.Connectivity.Tunnel.TunnelBackoffBase(),
			BackoffMax:   cfg.Connectivity.Tunnel.TunnelBackoffMax(),
			ExtraArgs:    cfg.Connectivity.Tunnel.ExtraArgs,
		}, logger)

		localAddr, tunnelErr := tunnelMgr.Start(ctx)
		if tunnelErr != nil {
			slog.Warn(
				"tunnel start failed; continuing without tunnel",
				"code", string(LogCodeTunnelStartFailed),
				"error", tunnelErr,
				"provider", cfg.Connectivity.Tunnel.Provider,
				"target", cfg.Connectivity.Tunnel.Target,
			)
		} else if localAddr != "" {
			// Rewrite endpoint addresses to route through the tunnel.
			slog.Info(
				"tunnel active; rewriting endpoint addresses",
				"code", string(LogCodeTunnelRewroteEndpoint),
				"local_addr", localAddr,
				"original_target", cfg.Connectivity.Tunnel.Target,
				"provider", cfg.Connectivity.Tunnel.Provider,
			)
			for i := range cfg.Endpoints {
				cfg.Endpoints[i].Address = localAddr
			}
			if cfg.Streaming.OTLP.Endpoint != "" {
				cfg.Streaming.OTLP.Endpoint = "http://" + localAddr
			}
		}
		defer tunnelMgr.Stop()
	}

	// Select store backend: PostgreSQL if DSN is configured, otherwise SQLite.
	// snapshot is set only for the encrypted SQLite backend (see below);
	// Postgres is durable on its own, so it stays nil.
	var st store.Store
	var snapshot func(context.Context) error
	if cfg.Postgres.DSN != "" {
		slog.Info("store backend selected: postgres",
			"code", string(LogCodeStorePostgresSelected))
		pgStore, pgErr := postgres.New(cfg.Postgres.DSN)
		if pgErr != nil {
			return fmt.Errorf("open postgres store: %w", pgErr)
		}
		defer func() { _ = pgStore.Close() }()
		if pgErr = pgStore.Migrate(ctx); pgErr != nil {
			return fmt.Errorf("migrate postgres store: %w", pgErr)
		}
		st = pgStore
	} else {
		slog.Info("store backend selected: sqlite",
			"code", string(LogCodeStoreSQLiteSelected),
			"path", dbPath)
		sqlite.WarnIfPathIsSuspect(slog.Default(), dbPath)
		dataDir := filepath.Dir(dbPath)
		if mkErr := os.MkdirAll(dataDir, 0o750); mkErr != nil {
			return fmt.Errorf("create data dir %s: %w", dataDir, mkErr)
		}
		encStore, sqlErr := openSQLiteStore(dbPath, cfg.Identity)
		if sqlErr != nil {
			return fmt.Errorf("open sqlite store: %w", sqlErr)
		}
		defer func() { _ = encStore.Close() }()
		if sqlErr = encStore.Migrate(ctx); sqlErr != nil {
			return fmt.Errorf("migrate sqlite store: %w", sqlErr)
		}
		st = encStore.Store
		// The encrypted working copy lives on tmpfs and is otherwise written
		// back to durable storage only on clean Close. Snapshot after each
		// scan cycle so a crash/OOM/power-loss loses at most one cycle's data
		// rather than everything since the agent started.
		snapshot = encStore.Snapshot
	}

	registry := discovery.NewRegistry()
	registry.Register(networkScanner(st, filepath.Dir(dbPath)))
	registry.Register(agent.New())
	registry.Register(mdnsdisc.New())
	registry.Register(ssdpdisc.New())
	registry.Register(wsddisc.New())
	registry.Register(lldpdisc.New())
	registry.Register(netbiosdisc.New())
	registry.Register(cloud.NewAWS())
	registry.Register(cloud.NewGCP())
	registry.Register(cloud.NewAzure())
	registry.Register(cloud.NewDNSRoute53())
	registry.Register(cloud.NewDNSCloudflare())
	registry.Register(cloud.NewDNSAzure())
	registry.Register(cloud.NewDNSGCP())
	registry.Register(storagedisc.NewSource())
	registry.Register(mdm.NewJamf())
	registry.Register(mdm.NewIntune())
	registry.Register(mdm.NewSCCM())
	registry.Register(cmdb.NewServiceNow())
	registry.Register(cmdb.NewNetBox())
	registry.Register(mdm.NewWorkspaceOne())
	registry.Register(mdm.NewKandji())
	registry.Register(cmdb.NewDevice42())
	registry.Register(cmdb.NewLansweeper())
	registry.Register(dockerdisc.New())
	registry.Register(osquerydisc.New())
	registry.Register(unifi.New())
	registry.Register(vpndisc.New())
	registry.Register(proxmox.New())
	registry.Register(snmp.New())
	registry.Register(ldapdisc.New())
	registry.Register(entradisc.New())
	registry.Register(vps.NewHetzner())
	registry.Register(vps.NewDigitalOcean())
	registry.Register(vps.NewVultr())
	registry.Register(vps.NewHostinger())
	registry.Register(vps.NewLinode())
	registry.Register(vps.NewScaleway())
	registry.Register(vps.NewOVHcloud())
	registry.Register(vps.NewUpCloud())
	registry.Register(vps.NewKamatera())
	registry.Register(wazuhdisc.New())

	// Attach the circuit breaker (RFC-0135 R5); nil when disabled via
	// safety.circuit_breaker.enabled: false. Also handed to the REST handler
	// below so /api/v1/source-health serves live circuit state.
	var circuitBreaker *safety.CircuitBreaker
	if cfg.Safety.CircuitBreaker.Enabled {
		circuitBreaker = safety.NewCircuitBreaker(safety.CircuitBreakerConfig{
			FailureThreshold: cfg.Safety.CircuitBreaker.FailureThreshold,
			CooldownDuration: cfg.CircuitBreakerCooldown(),
			SuccessThreshold: cfg.Safety.CircuitBreaker.SuccessThreshold,
		})
		if p, ok := st.(safety.HealthPersister); ok {
			circuitBreaker.SetPersister(p)
		}
		registry.SetCircuitBreaker(circuitBreaker)
	}
	dd := dedup.New(st)

	authorizer, err := classifier.NewAuthorizer(
		cfg.Classification.Authorization.AllowlistFile,
		cfg.Classification.Authorization.MatchFields,
	)
	if err != nil {
		return fmt.Errorf("create authorizer: %w", err)
	}
	manager := classifier.NewManager(cfg.Classification.Managed.RequiredControls)
	cls := classifier.New(authorizer, manager)

	// Set up OTLP emitter if endpoint is configured, otherwise noop.
	// The emitter is then wrapped by a streamctrl.Controller so the
	// RFC-0112 onboarding dashboard can Start/Stop streaming at runtime.
	var em emitter.Emitter
	// Host-metrics emitter (RFC-0157). Stays nil unless the OTLP endpoint is
	// configured AND the feature flag is on, which is what makes the feature
	// fully inert by default: no ticker, no gopsutil call, no bytes on the
	// wire.
	var metricsEmitter *emitter.OTLPMetricsEmitter
	if cfg.Streaming.OTLP.Endpoint != "" {
		// Build the RFC-0115 resource attribute set. Identity load is
		// best-effort: a missing identity file means we are running before
		// enrollment, in which case we still emit but with a zero AgentID
		// so the Collector can identify the unenrolled state.
		identityDir := cfg.Identity.DataDir
		if identityDir == "" {
			identityDir = filepath.Dir(dbPath)
		}
		var agentID uuid.UUID
		var agentIdentity *identity.Identity
		if id, idErr := identity.LoadOrCreate(identityDir, slog.Default()); idErr == nil {
			agentID = id.AgentID
			agentIdentity = id
		} else {
			slog.Warn("identity load failed; emitting telemetry with zero agent.id (pre-enrollment state)",
				"code", string(LogCodeTelemetryIdentityUnavailable),
				"error", idErr,
				"identity_dir", identityDir)
		}
		// Seed tenant.id from the agent's own client certificate (Subject
		// Organization, stamped by PKI at enrollment), falling back to
		// KITE_TENANT_ID. This is a HINT, not the authority: per RFC-0150 the
		// collector re-derives the tenant from the SAME presented certificate
		// (mTLS peer, or the Cloudflare-forwarded cert Subject) and overwrites
		// tenant.id server-side. Seeding it here keeps the attribute populated
		// for local visibility and for any path the collector does not rewrite;
		// it can never let the agent assert a tenant the collector rejects.
		tenantID := telresource.ResolveTenantID(
			cfg.Streaming.OTLP.TLS.CertFile,
			os.Getenv("KITE_TENANT_ID"),
		)
		if tenantID == "" {
			slog.Warn("no tenant hint resolved from certificate or KITE_TENANT_ID; "+
				"emitting with empty tenant.id (collector will stamp the "+
				"authoritative tenant from the presented certificate — RFC-0150)",
				"code", string(LogCodeTelemetryIdentityUnavailable),
				"cert_file", cfg.Streaming.OTLP.TLS.CertFile)
		}
		// Log the user who enrolled this agent, read from the same client
		// certificate (Subject OU user UUID + rfc822 SAN email, stamped by
		// PKI at enrollment). The email is PII, so only its digest is
		// logged. Certificates issued before user stamping simply don't
		// produce this line.
		if userID, userEmail := telresource.UserFromCertFile(
			cfg.Streaming.OTLP.TLS.CertFile,
		); userID != "" {
			slog.Info("agent enrolled-by user resolved from client certificate",
				"code", string(LogCodeTelemetryUserIdentityResolved),
				"user_id", userID,
				"user_email_sha256", telresource.HashEmail(userEmail))
		}
		resourceAttrs := telresource.Build(telresource.Config{
			AgentID:        agentID,
			ServiceVersion: version,
			TenantID:       tenantID,
			Environment:    os.Getenv("KITE_DEPLOYMENT_ENVIRONMENT"),
		})

		otlpCfg := emitter.OTLPConfig{
			Endpoint: cfg.Streaming.OTLP.Endpoint,
			Protocol: cfg.Streaming.OTLP.Protocol,
			TLS: emitter.TLSConfig{
				Enabled:  cfg.Streaming.OTLP.TLS.Enabled,
				CertFile: cfg.Streaming.OTLP.TLS.CertFile,
				KeyFile:  cfg.Streaming.OTLP.TLS.KeyFile,
				CAFile:   cfg.Streaming.OTLP.TLS.CAFile,
			},
			Resource: resourceAttrs,
		}
		// Contract v1.3: every log record carries its own Ed25519 signature
		// and the identity fingerprint, verifiable after the batch has been
		// unwrapped, split and stored. Pre-enrollment (no identity yet) the
		// records go out unsigned, which the receiver can tell from the
		// absent attributes.
		if agentIdentity != nil {
			otlpCfg.RecordSigner = agentIdentity
		}
		// Misconfigured payload protection fails start-up: an operator who
		// turned it on must not silently get unprotected telemetry.
		sealer, protection, protErr := buildOTLPProtection(cfg.Streaming.OTLP, agentIdentity, slog.Default())
		if protErr != nil {
			return protErr
		}
		otlpCfg.Sealer = sealer
		otlpCfg.Protection = protection
		otlpEmitter, otlpErr := emitter.NewOTLP(otlpCfg, version)
		if otlpErr != nil {
			return fmt.Errorf("create OTLP emitter: %w", otlpErr)
		}
		// Wrap the OTLP emitter with a durable disk-backed overflow buffer so
		// telemetry that cannot be delivered (endpoint down, retries exhausted)
		// is spooled to queue.db and replayed on reconnect instead of dropped.
		// The spool lives beside the main DB (same data dir).
		durableEmitter, durErr := endpoint.NewDurableEmitter(ctx, otlpEmitter, filepath.Dir(dbPath), slog.Default())
		if durErr != nil {
			return fmt.Errorf("create durable emitter: %w", durErr)
		}
		durableEmitter.Start(ctx)
		em = durableEmitter
		// durableEmitter.Shutdown chains to the inner OTLP emitter's Shutdown,
		// so a single deferred Shutdown covers both.
		defer func() { _ = durableEmitter.Shutdown(context.Background()) }()
		slog.Info(
			"OTLP emitter configured with durable spool; events will be streamed upstream",
			"code", string(LogCodeTelemetryOTLPConfigured),
			"endpoint", cfg.Streaming.OTLP.Endpoint,
			"protocol", cfg.Streaming.OTLP.Protocol,
			"tls_enabled", cfg.Streaming.OTLP.TLS.Enabled,
			"cert_file", cfg.Streaming.OTLP.TLS.CertFile,
			"payload_protection", string(otlpEmitter.Protection()),
		)

		// RFC-0157: a second OTLP signal on the same endpoint, certificate,
		// and resource identity — only the path differs (/v1/metrics vs
		// /v1/logs). Off unless the operator opted in; a construction
		// failure degrades to "no host metrics", never to a failed start-up,
		// because resource telemetry must not be able to take the agent down
		// (R3).
		if cfg.HostMetricsEnabled() {
			me, meErr := emitter.NewOTLPMetrics(otlpCfg)
			if meErr != nil {
				slog.Warn("host metrics emitter unavailable; host metrics will not be streamed",
					"code", string(LogCodeHostMetricsEmitFailed),
					"error", meErr)
			} else {
				metricsEmitter = me
				defer func() { _ = me.Shutdown(context.Background()) }()
				slog.Info("host metrics emitter configured",
					"code", string(LogCodeHostMetricsConfigured),
					"interval", cfg.HostMetricsInterval().String(),
					"endpoint", cfg.Streaming.OTLP.Endpoint)
			}
		}
	} else {
		em = emitter.NewNoop()
		slog.Info("OTLP not configured; events will not be streamed (noop emitter)",
			"code", string(LogCodeTelemetryOTLPDisabled))
	}

	// Wrap the emitter so /api/v1/stream/{start,stop} from the dashboard
	// can gate OTLP emission without restarting the binary.
	streamCtrl := streamctrl.New(em)
	// Default to running so legacy behaviour is preserved: `agent --stream`
	// emits immediately unless the operator presses Stop from the UI.
	_ = streamCtrl.Start(ctx)
	em = streamCtrl

	defaultRules := []model.SeverityRule{
		{IsAuthorized: model.AuthorizationUnauthorized, IsManaged: model.ManagedUnmanaged, Severity: model.SeverityCritical},
		{IsAuthorized: model.AuthorizationUnauthorized, Severity: model.SeverityHigh},
		{IsManaged: model.ManagedUnmanaged, Severity: model.SeverityMedium},
	}
	pol := policy.New(defaultRules, cfg.StaleThresholdDuration())

	eng := engine.New(st, registry, dd, cls, em, pol)

	// Identity for heartbeat signing + tamper reconciliation. The same
	// identity.json that gates SQLite encryption is reused — LoadOrCreate
	// is idempotent. A failure here is non-fatal (matches the telemetry
	// emit path above which already tolerates zero AgentID).
	engIdentityDir := cfg.Identity.DataDir
	if engIdentityDir == "" {
		engIdentityDir = filepath.Dir(dbPath)
	}
	if scanID, idErr := identity.LoadOrCreate(engIdentityDir, slog.Default()); idErr == nil {
		eng.SetIdentity(scanID)
	} else {
		slog.Warn("identity unavailable for engine; synthetic-finding observability disabled",
			"code", string(LogCodeEngineIdentityUnavailable),
			"error", idErr,
			"identity_dir", engIdentityDir)
	}

	// Scan coordinator owns engine invocations triggered via the REST API.
	// The CLI paths below still call eng.Run directly; the coordinator is
	// wired in here so future phases (RFC-0104) can attach HTTP handlers
	// and so SIGTERM fans out to any in-flight API-triggered scan.
	coord := scan.New(eng, st, ctx, logger)
	// Registered for the upgrade watcher, so a binary-swap self-restart
	// defers until no scan is in flight.
	activeScanCoordinator.Store(coord)

	// Start REST API in background.
	apiHandler := rest.New(st, logger)
	apiHandler.SetScanCoordinator(coord)
	apiHandler.SetBaseConfig(cfg)
	apiHandler.SetCircuitBreaker(circuitBreaker)
	if reader, ok := st.(rest.NetworkScanReader); ok {
		apiHandler.SetNetworkScanReader(reader)
	}
	// fleet.api_key turns on the RFC-0063 MTLSOrAPIKey middleware, which
	// only Handler() applies — the bare Mux() would serve unauthenticated.
	apiHandler.SetAPIKey(cfg.Fleet.APIKey)

	// Empty api.addr disables the REST API, mirroring the dashboard's
	// empty-addr semantics below. Override via config or KITE_API_ADDR
	// (e.g. when another service already owns :8080).
	apiAddr := cfg.API.Addr
	var apiSrv *http.Server
	if apiAddr != "" {
		if cfg.Fleet.APIKey == "" && !isLoopbackListenAddr(apiAddr) {
			slog.Warn("REST API is reachable from the network without authentication; set fleet.api_key or bind api.addr to 127.0.0.1",
				"code", string(LogCodeAPIUnauthenticatedExposed),
				"addr", apiAddr)
		}
		apiSrv = &http.Server{
			Addr:              apiAddr,
			Handler:           apiHandler.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			slog.Info("REST API server starting",
				"code", string(LogCodeAPIStarting),
				"addr", apiAddr)
			if srvErr := apiSrv.ListenAndServe(); srvErr != nil && srvErr != http.ErrServerClosed {
				slog.Error("REST API server exited with error",
					append([]any{
						"code", string(LogCodeAPIServerFailed),
						"error", srvErr,
						"addr", apiAddr,
					}, addrInUseHint(srvErr, apiAddr, "api.addr / KITE_API_ADDR")...)...)
			}
		}()
	} else {
		slog.Info("REST API server disabled (api.addr is empty)",
			"code", string(LogCodeAPIDisabled))
	}

	// Dashboard with a live scan coordinator: "Run Scan" actually runs.
	// Empty dashboardAddr disables the dashboard (useful for headless deploys).
	var dashSrv *http.Server
	if dashboardAddr != "" {
		connectorSecrets, secretErr := openConnectorSecretStore(dbPath, cfg.Identity, logger)
		if secretErr != nil {
			return secretErr
		}
		rc := dashboard.NewReportContext(ctx, st, dbPath, version, commit)
		dashOpts := dashboard.Options{
			Coordinator:      coord,
			BaseConfig:       cfg,
			StreamController: dashboardStreamAdapter{streamCtrl},
			AppVersion:       version,
			Commit:           commit,
			Date:             date,
			ConfigFile:       cfgFile,
			PlatformEndpoint: cfg.Streaming.OTLP.Endpoint,
			OAuth:            dashboardOAuthOptions(cfg),
			CertsDir:         certsDir,
			SecretStore:      connectorSecrets,
		}
		if enableDashboardInstall {
			dashOpts.Installer = newRealInstaller()
		}
		// osqueryd, when present, is just another table source: its tables
		// render through the same generic catalog and grids as kite.db
		// tables. Absent or dead daemons degrade to an empty catalog.
		dashOpts.TableSources = []store.TableSource{osquerydisc.NewTableSource()}
		dashSrv = dashboard.Serve(dashboardAddr, st, rc, logger, dashOpts)
		// The agent prints no banner, so the reachable URLs go in the
		// start log: "addr" says what was bound, "urls" says where to
		// point a browser, which for a wildcard bind is not the same
		// thing. Notes carry a bind that cannot work at all.
		dashReach := dashboardReachability(dashboardAddr)
		go func() {
			slog.Info("dashboard server starting",
				append([]any{
					"code", string(LogCodeDashboardStarting),
					"addr", dashboardAddr,
					"urls", strings.Join(reachableURLList(dashReach), " "),
					"app_version", version,
					"commit", commit,
				}, reachabilityNoteAttrs(dashReach)...)...)
			if srvErr := dashSrv.ListenAndServe(); srvErr != nil && srvErr != http.ErrServerClosed {
				slog.Error("dashboard server exited with error",
					append([]any{
						"code", string(LogCodeDashboardServerFailed),
						"error", srvErr,
						"addr", dashboardAddr,
					}, addrInUseHint(srvErr, dashboardAddr, "--dashboard-addr / dashboard.addr")...)...)
			}
		}()
	}

	if !stream {
		// One-shot mode via agent command (no --stream flag).
		result, scanErr := eng.Run(ctx, cfg)
		if scanErr != nil {
			return fmt.Errorf("agent scan failed: %w", scanErr)
		}
		_, _ = fmt.Fprintf(os.Stderr, "Agent scan complete: %d total, %d new, %d updated, %d stale\n",
			result.TotalMachines, result.NewMachines, result.UpdatedMachines, result.StaleMachines)
		return nil
	}

	// Continuous streaming mode.
	scanInterval := cfg.StreamingInterval()
	if interval != "" {
		if d, parseErr := time.ParseDuration(interval); parseErr == nil {
			scanInterval = d
		}
	}

	slog.Info("agent streaming mode starting",
		"code", string(LogCodeScanStreamingStarting),
		"interval", scanInterval.String(),
		"app_version", version)

	// Local host listeners with default service fingerprinting: enumerate this
	// host's LISTEN sockets, name each open TCP port's service via fingerprintx,
	// and save them to host_listeners — refreshed with each scan. Zero-config
	// (no scan scope needed); only skipped when the store can't persist them.
	var listenerCollector *hostlisteners.Collector
	if lc, ok := hostlisteners.New(st, nil, servicefp.New(servicefp.DefaultTimeout), nil); ok {
		listenerCollector = lc
		slog.Info("host listeners collection enabled",
			"code", string(LogCodeHostListenersConfigured))
	}
	collectHostListeners := func() {
		if listenerCollector == nil {
			return
		}
		if err := listenerCollector.CollectAndStore(ctx); err != nil {
			slog.Warn("host listeners collection failed",
				"code", string(LogCodeHostListenersFailed), "error", err)
		}
	}

	// Local storage inventory + capacity metrics: enumerate this host's mounted
	// filesystems, their used/total bytes and inodes, and their encryption
	// posture, into host_volumes — which is what the dashboard's Volumes page
	// reads. Zero-config, like listeners; only skipped when the store can't
	// persist volumes.
	var volumeCollector *hostvolumes.Collector
	var volumeBusy atomic.Bool
	if vc, ok := hostvolumes.New(st, nil, nil); ok {
		volumeCollector = vc
		slog.Info("host volumes collection enabled",
			"code", string(LogCodeHostVolumesConfigured),
			"interval", hostVolumesInterval.String())
	}
	// Always off the caller's goroutine: statfs on a wedged NFS mount blocks
	// uninterruptibly in the kernel, so a storage cycle may never be on the
	// path of agent startup or the scan loop. The busy flag drops a tick rather
	// than overlapping cycles — one skipped capacity sample is harmless,
	// because the next tick re-reads absolute values rather than deltas.
	collectHostVolumes := func() {
		if volumeCollector == nil || !volumeBusy.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer volumeBusy.Store(false)
			if err := volumeCollector.CollectAndStore(ctx); err != nil {
				slog.Warn("host volumes collection failed",
					"code", string(LogCodeHostVolumesFailed), "error", err)
			}
		}()
	}

	// A fresh SQLite collector stays empty until onboarding supplies its
	// directory connection. The onboarding AD step starts the first scan
	// automatically; already-enrolled installations retain startup scanning.
	runInitialScan := true
	if identities, ok := st.(interface {
		GetEnrolledIdentity(context.Context) (*sqlite.EnrolledIdentity, error)
	}); ok {
		_, identityErr := identities.GetEnrolledIdentity(ctx)
		runInitialScan = identityErr == nil
	}
	if runInitialScan {
		if result, scanErr := eng.Run(ctx, cfg); scanErr != nil {
			slog.Error("initial scan failed at startup",
				"code", string(LogCodeScanInitialFailed),
				"error", scanErr)
		} else {
			slog.Info(
				"initial scan complete",
				"code", string(LogCodeScanInitialComplete),
				"total", result.TotalMachines,
				"new", result.NewMachines,
				"updated", result.UpdatedMachines,
				"events_emitted", result.EventsEmitted,
			)
		}
	} else {
		slog.Info("initial scan deferred until collector onboarding completes")
	}
	// Populate host_listeners right after the first scan wrote the local
	// machine (a no-op if the scan produced no local machine).
	collectHostListeners()
	collectHostVolumes()

	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()

	// Host metrics ride their own ticker (RFC-0157 §9, Alternative 4): a
	// 6-hour scan cadence cannot catch a transient CPU or disk spike, and
	// coupling the two would make a slow, heavy discovery scan able to delay
	// a fast, cheap resource sample. When the feature is off the channel
	// stays nil, and a receive on a nil channel blocks forever — so the
	// select arm is simply never selected and no ticker goroutine runs.
	var hostMetricsTicks <-chan time.Time
	var hostMetricsBusy atomic.Bool
	if metricsEmitter != nil {
		hostMetricsInterval := cfg.HostMetricsInterval()
		hostMetricsTicker := time.NewTicker(hostMetricsInterval)
		defer hostMetricsTicker.Stop()
		hostMetricsTicks = hostMetricsTicker.C
	}

	// Storage rides its own ticker rather than the scan cycle. Volumes are
	// inventory, but their capacity is a metric — and the 6h default scan
	// cadence would leave the dashboard's usage figures up to six hours stale,
	// which is useless for the thing an operator actually wants from them
	// ("is anything about to fill up?"). The cost of a cycle is a partition
	// walk plus one statfs per mount, so a minutes-scale cadence is cheap.
	var volumeTicks <-chan time.Time
	if volumeCollector != nil {
		volumeTicker := time.NewTicker(hostVolumesInterval)
		defer volumeTicker.Stop()
		volumeTicks = volumeTicker.C
	}

	// Local RAM time series (RFC-0157's durable counterpart): sample memory on
	// its own ticker and persist it to the store, independent of OTLP. On by
	// default; the store must support MemorySampleStore (SQLite does, Postgres
	// may not) or the ticker stays nil and the arm is never selected.
	var memSampleTicks <-chan time.Time
	var memSampleBusy atomic.Bool
	var memSampler *memoryseries.Sampler
	if cfg.MemoryHistoryEnabled() {
		if sampler, ok := memoryseries.New(st, nil, cfg.MemoryRetention(), nil); ok {
			memSampler = sampler
			memSampleTicker := time.NewTicker(cfg.MemorySampleInterval())
			defer memSampleTicker.Stop()
			memSampleTicks = memSampleTicker.C
			slog.Info("memory time series enabled",
				"code", string(LogCodeMemorySeriesConfigured),
				"interval", cfg.MemorySampleInterval().String(),
				"retention", cfg.MemoryRetention().String())
		}
	}

	for {
		select {
		case <-ctx.Done():
			slog.Info("agent shutting down: context cancelled",
				"code", string(LogCodeAgentShutdown),
				"reason", ctx.Err().Error())
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if apiSrv != nil {
				_ = apiSrv.Shutdown(shutdownCtx)
			}
			if dashSrv != nil {
				_ = dashSrv.Shutdown(shutdownCtx)
			}
			// Cancel any API-triggered scan still in flight so the goroutine
			// can finalise the ScanRun row before the process exits.
			_ = coord.Shutdown(shutdownCtx)
			_ = em.Shutdown(shutdownCtx)
			return nil
		case <-ticker.C:
			if result, scanErr := eng.Run(ctx, cfg); scanErr != nil {
				slog.Error("periodic scan failed",
					"code", string(LogCodeScanPeriodicFailed),
					"error", scanErr,
					"interval", scanInterval.String())
			} else {
				slog.Info(
					"periodic scan complete",
					"code", string(LogCodeScanPeriodicComplete),
					"total", result.TotalMachines,
					"new", result.NewMachines,
					"updated", result.UpdatedMachines,
					"stale", result.StaleMachines,
					"events_emitted", result.EventsEmitted,
				)
				// Persist a durable, atomic snapshot of the just-written scan
				// so a subsequent crash/OOM/power-loss can't discard it. Best
				// effort: a snapshot failure must not stop the agent (the next
				// cycle retries, and clean shutdown still encrypts on Close).
				if snapshot != nil {
					if snapErr := snapshot(ctx); snapErr != nil {
						slog.Warn("durability snapshot after scan failed",
							"code", string(LogCodeScanPeriodicComplete),
							"error", snapErr)
					}
				}
				// Refresh the host's listeners + service fingerprints alongside
				// the scan.
				collectHostListeners()
			}
		case <-volumeTicks:
			// collectHostVolumes already runs off-loop and drops when busy.
			collectHostVolumes()
		case <-hostMetricsTicks:
			// Off the loop goroutine: a hung mount inside gopsutil or a
			// retrying transport can cost tens of seconds, and R3 says
			// neither may interrupt a discovery scan. The busy flag drops
			// the tick rather than overlapping cycles — for a 60s-cadence
			// resource signal, one skipped sample beats a pile-up. An
			// in-flight cycle observes ctx and unwinds on shutdown.
			if hostMetricsBusy.CompareAndSwap(false, true) {
				go func() {
					defer hostMetricsBusy.Store(false)
					emitHostMetrics(ctx, metricsEmitter, streamCtrl.Enabled())
				}()
			}
		case <-memSampleTicks:
			// Same off-loop, drop-on-busy discipline as host metrics: a slow
			// gopsutil read must never delay a discovery scan, and one skipped
			// memory sample is harmless.
			if memSampler != nil && memSampleBusy.CompareAndSwap(false, true) {
				go func() {
					defer memSampleBusy.Store(false)
					if err := memSampler.SampleOnce(ctx); err != nil {
						slog.Warn("memory sample failed",
							"code", string(LogCodeMemorySeriesSampleFailed),
							"error", err)
					}
				}()
			}
		}
	}
}

// hostMetricsCollectTimeout bounds a single collection cycle. It sits below
// config.MinHostMetricsInterval (15s floor, 60s default) so a slow cycle can
// never overlap the next tick's.
const hostMetricsCollectTimeout = 10 * time.Second

// hostVolumesInterval is how often the local storage inventory and its
// capacity metrics are refreshed into host_volumes. Five minutes is well
// inside "a disk filling up is still actionable" while costing one partition
// walk plus a statfs per mount — orders of magnitude cheaper than a discovery
// scan. It is a constant rather than a config key on purpose: there is no
// workload here worth tuning, and the knob would be one more thing to get
// wrong. Promote it to config if a deployment ever needs a different cadence.
const hostVolumesInterval = 5 * time.Minute

// emitHostMetrics runs one host-metrics collect-and-emit cycle (RFC-0157
// §5.3). Every failure path here is a warning and a return: neither a
// gopsutil failure nor a transport failure may interrupt discovery scans,
// log emission, or the process (R3).
func emitHostMetrics(
	ctx context.Context,
	metricsEmitter *emitter.OTLPMetricsEmitter,
	streamEnabled bool,
) {
	if metricsEmitter == nil || !streamEnabled {
		// Paused from the dashboard's Stop button, same as logs.
		return
	}

	// Bound the cycle well inside the 60s cadence floor. gopsutil's
	// syscall-backed readers cannot be interrupted mid-read, but everything
	// between them can, so a host with a wedged mount degrades to a skipped
	// tick instead of a collector goroutine parked until shutdown.
	collectCtx, cancelCollect := context.WithTimeout(ctx, hostMetricsCollectTimeout)
	defer cancelCollect()

	snap, err := hostmetrics.Collect(collectCtx)
	if err != nil {
		if ctx.Err() != nil {
			// The parent context died: the agent is stopping mid-cycle.
			// That is an orderly shutdown, and logging it as a collection
			// fault would put a warning in every clean stop.
			return
		}
		slog.Warn("host metrics collection failed",
			"code", string(LogCodeHostMetricsCollectFailed),
			"error", err,
			"sample_count", len(snap.Samples),
			"failures", strings.Join(snap.Failures, "; "))
		return
	}
	if len(snap.Failures) > 0 {
		// A partial snapshot is still worth emitting; say so once per tick
		// so an operator can tell "this host has no load average" from
		// "this host stopped reporting". Sources the platform simply does
		// not implement ride along as context rather than raising the
		// warning themselves — they would never stop firing.
		slog.Warn("host metrics collection degraded; emitting partial snapshot",
			"code", string(LogCodeHostMetricsCollectDegraded),
			"sample_count", len(snap.Samples),
			"failures", strings.Join(snap.Failures, "; "),
			"unsupported", strings.Join(snap.Unsupported, ","))
	}

	if emitErr := metricsEmitter.EmitSnapshot(ctx, snap); emitErr != nil {
		// sendWithRetry already backed off internally; this is the
		// give-up log. The next tick's data is unaffected.
		slog.Warn("host metrics emit failed",
			"code", string(LogCodeHostMetricsEmitFailed),
			"error", emitErr,
			"sample_count", len(snap.Samples))
	}
}

// ---------------------------------------------------------------------------
// report command
// ---------------------------------------------------------------------------

func newReportCmd() *cobra.Command {
	var (
		dbPath string
		format string
		output string
	)

	cmd := &cobra.Command{
		Use:        "report",
		Deprecated: `use the dashboard ("kite-collector dashboard") and its CSV/JSON exports`,
		Short:      "Generate machine inventory report",
		Long: `Read the SQLite database and produce a report in the requested format.
Supported formats: json, csv, table, html.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(dbPath, format, output)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "./kite.db", "path to SQLite database")
	cmd.Flags().StringVar(&format, "format", "table", "report format: json, csv, table, html")
	cmd.Flags().StringVar(&output, "output", "", "output file path (default: stdout)")

	return cmd
}

func runReport(dbPath, format, outputPath string) error {
	ctx := context.Background()

	encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = encStore.Close() }()
	st := encStore.Store

	machines, err := st.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return fmt.Errorf("list machines: %w", err)
	}

	latestRun, _ := st.GetLatestScanRun(ctx)

	// If an output file is requested, redirect stdout.
	if outputPath != "" {
		f, fErr := os.Create(outputPath) //#nosec G304 -- path from trusted CLI flag
		if fErr != nil {
			return fmt.Errorf("create output file: %w", fErr)
		}
		defer func() { _ = f.Close() }()
		os.Stdout = f
	}

	// Collect findings for the report.
	allFindings, _ := st.ListFindings(ctx, store.FindingFilter{})

	switch strings.ToLower(format) {
	case "json":
		report := map[string]any{
			"generated_at":   time.Now().UTC().Format(time.RFC3339),
			"total_machines": len(machines),
			"machines":       machines,
		}
		if latestRun != nil {
			report["latest_scan"] = latestRun
		}
		if len(allFindings) > 0 {
			report["findings"] = allFindings
			report["total_findings"] = len(allFindings)
		}
		return formatJSON(report)
	case "csv":
		formatCSV(machines)
	case "html":
		return formatHTMLReport(ctx, st, machines, latestRun)
	default:
		if latestRun != nil {
			fmt.Printf(
				"Latest scan: %s (total: %d, new: %d, stale: %d)\n\n",
				timefmt.Format(latestRun.StartedAt),
				latestRun.TotalMachines,
				latestRun.NewMachines,
				latestRun.StaleMachines,
			)
		}
		formatTable(machines)
	}

	return nil
}

// ---------------------------------------------------------------------------
// query command
// ---------------------------------------------------------------------------

func newQueryCmd() *cobra.Command {
	var (
		dbPath   string
		limit    int
		severity string
	)

	cmd := &cobra.Command{
		Use:        "query <target>",
		Deprecated: `use the dashboard tables browser, or sqlite3 directly (docs/sqlite-cheatsheet.md)`,
		Short:      "Query the SQLite database",
		Long: `Run a human-friendly query against the kite-collector SQLite database.

Targets:
  machines     List discovered machines
  software   List installed software packages
  findings   List configuration findings
  scans      List scan history`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"machines", "software", "findings", "scans"},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runQuery(args[0], dbPath, limit, severity)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "./kite.db", "path to SQLite database")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum rows to return")
	cmd.Flags().StringVar(&severity, "severity", "", "filter findings by severity")

	return cmd
}

func runQuery(target, dbPath string, limit int, severity string) error {
	queries := map[string]string{
		"machines": "SELECT hostname, machine_type, os_family, is_authorized, discovery_source, last_seen_at FROM machines ORDER BY last_seen_at DESC",
		"software": "SELECT software_name, version, package_manager, cpe23 FROM installed_software ORDER BY software_name",
		"findings": "SELECT check_id, severity, cwe_id, title FROM config_findings ORDER BY severity",
		"scans":    "SELECT started_at, status, total_machines, new_machines, stale_machines FROM scan_runs ORDER BY started_at DESC",
	}

	q, ok := queries[target]
	if !ok {
		return fmt.Errorf("unknown query target: %s (use: machines, software, findings, scans)", target)
	}

	if severity != "" && target == "findings" {
		q = "SELECT check_id, severity, cwe_id, title FROM config_findings WHERE severity = ? ORDER BY severity"
	}

	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}

	encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = encStore.Close() }()

	innerStore, ok := encStore.Store.(*sqlite.SQLiteStore)
	if !ok {
		return errors.New("query requires SQLite backend")
	}
	db := innerStore.RawDB()

	ctx := context.Background()
	var rows *sql.Rows
	if severity != "" && target == "findings" {
		rows, err = db.QueryContext(ctx, q, severity) //#nosec G201 -- query is from static map, severity is parameterized
	} else {
		rows, err = db.QueryContext(ctx, q) //#nosec G201 -- query and limit are from static map and validated int
	}
	if err != nil {
		return fmt.Errorf("query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return fmt.Errorf("columns: %w", err)
	}

	// Print as formatted table.
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, strings.ToUpper(strings.Join(cols, "\t")))

	values := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range values {
		ptrs[i] = &values[i]
	}

	count := 0
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return fmt.Errorf("scan row: %w", err)
		}
		parts := make([]string, len(cols))
		for i, v := range values {
			if v == nil {
				parts[i] = ""
			} else {
				parts[i] = fmt.Sprintf("%v", v)
			}
		}
		_, _ = fmt.Fprintln(w, strings.Join(parts, "\t"))
		count++
	}

	_ = w.Flush()
	_, _ = fmt.Fprintf(os.Stderr, "\n%s\n", plural.Count(count, "row"))

	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate query rows: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// db command
// ---------------------------------------------------------------------------

func newDBCmd() *cobra.Command {
	var dbPath string

	cmd := &cobra.Command{
		Use:        "db",
		Deprecated: `use the dashboard tables browser, or sqlite3 directly (docs/sqlite-cheatsheet.md)`,
		Short:      "Open SQLite shell with table formatting",
		Long: `Launch the sqlite3 CLI with human-friendly defaults (.mode table,
.headers on) pre-configured. Requires sqlite3 to be installed.

If sqlite3 is not installed, prints a help message instead.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDB(dbPath)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "./kite.db", "path to SQLite database")

	return cmd
}

func runDB(dbPath string) error {
	// Check if the database is encrypted — sqlite3 CLI cannot read it.
	encrypted, err := sqlite.IsEncrypted(dbPath)
	if err == nil && encrypted {
		fmt.Println("Database is encrypted at rest. The sqlite3 CLI cannot read it.")
		fmt.Println()
		fmt.Println("Browse and export its tables in the dashboard:")
		fmt.Println()
		fmt.Println("  kite-collector dashboard")
		fmt.Println()
		fmt.Println("To query it with sqlite3, open the decrypted working copy while a")
		fmt.Println("kite-collector process has the database open: docs/sqlite-cheatsheet.md")
		return nil
	}

	sqlite3Path, err := exec.LookPath("sqlite3")
	if err != nil {
		fmt.Println("sqlite3 is not installed or not in PATH.")
		fmt.Println()
		switch runtime.GOOS {
		case "darwin":
			fmt.Println("  Install: brew install sqlite3")
		case "linux":
			fmt.Println("  Install: sudo apt install sqlite3  (Debian/Ubuntu)")
			fmt.Println("           sudo pacman -S sqlite     (Arch)")
			fmt.Println("           sudo dnf install sqlite   (Fedora/RHEL)")
		case "windows":
			fmt.Println("  Download from: https://www.sqlite.org/download.html")
		}
		fmt.Println()
		fmt.Println("  Or browse the tables in the dashboard: kite-collector dashboard")
		return nil
	}

	// Create an init file for table mode.
	initSQL := ".mode table\n.headers on\n.prompt 'kite> ' '   > '\n"
	initFile, err := os.CreateTemp("", "kite-sqlite-init-*.sql")
	if err != nil {
		return fmt.Errorf("create init file: %w", err)
	}
	defer func() { _ = os.Remove(initFile.Name()) }()
	if _, err := initFile.WriteString(initSQL); err != nil {
		return fmt.Errorf("write init file: %w", err)
	}
	_ = initFile.Close()

	cmd := exec.CommandContext(context.Background(), sqlite3Path, "-init", initFile.Name(), dbPath) //#nosec G204 -- sqlite3Path from LookPath, dbPath from trusted CLI flag
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run sqlite3: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// error command
// ---------------------------------------------------------------------------

func newErrorCmd() *cobra.Command {
	var listAll bool

	cmd := &cobra.Command{
		Use:        "error [code]",
		Deprecated: `"kite-collector status" and "doctor" print error hints inline; see docs/errors.md`,
		Short:      "Look up a kite-collector error code",
		Long: `Display detailed information about a kite-collector error code including
the cause and OS-specific remediation steps.

Example: kite-collector error KITE-E001`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if listAll {
				for _, code := range kiteerrors.Codes() {
					e := kiteerrors.Lookup(code)
					fmt.Printf("  %s  %s\n", e.Code, e.Message)
				}
				return nil
			}
			if len(args) == 0 {
				fmt.Println("Usage: kite-collector error <code>")
				fmt.Println()
				fmt.Println("Known error codes:")
				for _, code := range kiteerrors.Codes() {
					e := kiteerrors.Lookup(code)
					fmt.Printf("  %s  %s\n", e.Code, e.Message)
				}
				return nil
			}
			e := kiteerrors.Lookup(args[0])
			if e == nil {
				return fmt.Errorf("unknown error code: %s", args[0])
			}
			fmt.Print(e.Format())
			return nil
		},
	}

	cmd.Flags().BoolVar(&listAll, "list", false, "list all error codes")

	return cmd
}

// ---------------------------------------------------------------------------
// version command
// ---------------------------------------------------------------------------

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("kite-collector %s\n", version)
			fmt.Printf("  commit:  %s\n", commit)
			fmt.Printf("  built:   %s\n", date)
			fmt.Printf("  go:      %s\n", runtime.Version())
			fmt.Printf("  os/arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
			n := sqlite.EmbeddedMigrationCount()
			fmt.Printf("  schema:  v%d (%s embedded)\n", n, plural.Count(n, "migration"))
		},
	}
}

// ---------------------------------------------------------------------------
// migrate command
// ---------------------------------------------------------------------------

func newMigrateCmd() *cobra.Command {
	var (
		dbPath string
		status bool
		repair string
		dryRun bool
	)

	cmd := &cobra.Command{
		Use:    "migrate",
		Hidden: true,
		Short:  "Run or inspect database migrations",
		Long: `Apply pending embedded SQL migrations to the SQLite database,
show migration status, or repair a failed migration entry.

Examples:
  kite-collector migrate                          # apply pending migrations
  kite-collector migrate --status                 # show applied/pending
  kite-collector migrate --dry-run                # show what would run
  kite-collector migrate --repair 20260405000000_config_findings  # allow re-apply`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMigrate(dbPath, status, repair, dryRun)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "./kite.db", "path to SQLite database")
	cmd.Flags().BoolVar(&status, "status", false, "show applied and pending migrations")
	cmd.Flags().StringVar(&repair, "repair", "", "remove migration entry for re-application")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be applied without running")

	return cmd
}

func runMigrate(dbPath string, status bool, repair string, dryRun bool) error {
	ctx := context.Background()

	dataDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = encStore.Close() }()
	st, ok := encStore.Store.(*sqlite.SQLiteStore)
	if !ok {
		return errors.New("migrate requires SQLite backend")
	}

	switch {
	case status:
		return showMigrationStatus(ctx, st, dbPath)
	case repair != "":
		if err := st.RepairMigration(ctx, repair); err != nil {
			return fmt.Errorf("repair migration: %w", err)
		}
		return nil
	case dryRun:
		return showPendingMigrations(ctx, st)
	default:
		if mErr := st.Migrate(ctx); mErr != nil {
			return fmt.Errorf("apply migrations: %w", mErr)
		}
		_, _ = fmt.Fprintln(os.Stderr, "all migrations applied")
		return nil
	}
}

func showMigrationStatus(ctx context.Context, st *sqlite.SQLiteStore, dbPath string) error {
	infos, err := st.MigrationStatus(ctx)
	if err != nil {
		return fmt.Errorf("migration status: %w", err)
	}

	fmt.Printf("\n  Migration Status (SQLite: %s)\n", dbPath)
	fmt.Printf("  %s\n", strings.Repeat("=", 60))
	fmt.Printf("  %-30s %-10s %s\n", "VERSION", "STATUS", "CHECKSUM")

	applied, pending := 0, 0
	for _, info := range infos {
		if info.Applied {
			fmt.Printf("  %-30s applied (%s)  %s\n",
				info.Version, info.AppliedAt, info.AppliedChecksum[:12])
			applied++
		} else {
			fmt.Printf("  %-30s pending       %s\n",
				info.Version, info.Checksum[:12])
			pending++
		}
	}

	fmt.Printf("\n  Applied: %d | Pending: %d\n\n", applied, pending)
	return nil
}

func showPendingMigrations(ctx context.Context, st *sqlite.SQLiteStore) error {
	infos, err := st.MigrationStatus(ctx)
	if err != nil {
		return fmt.Errorf("migration status: %w", err)
	}

	pending := 0
	for _, info := range infos {
		if !info.Applied {
			fmt.Printf("  would apply: %s (%s)\n", info.Version, info.Checksum[:12])
			pending++
		}
	}

	if pending == 0 {
		fmt.Println("  all migrations already applied")
	} else {
		fmt.Printf("\n  %s would be applied\n", plural.Count(pending, "migration"))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Output formatting helpers
// ---------------------------------------------------------------------------

// formatJSON marshals v as indented JSON and writes it to stdout.
func formatJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	return nil
}

// formatTable renders machines as a human-readable table.
func formatTable(machines []model.Machine) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "HOSTNAME\tTYPE\tOS\tAUTHORIZED\tMANAGED\tSOURCE\tLAST SEEN")
	for _, a := range machines {
		osInfo := a.OSFamily
		if a.OSVersion != "" {
			osInfo = a.OSVersion
		}
		_, _ = fmt.Fprintf(
			w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			a.Hostname,
			a.MachineType,
			osInfo,
			a.IsAuthorized,
			a.IsManaged,
			a.DiscoverySource,
			timefmt.Format(a.LastSeenAt),
		)
	}
	_ = w.Flush()
}

// formatCSV writes machines as CSV to stdout.
func formatCSV(machines []model.Machine) {
	w := csv.NewWriter(os.Stdout)
	defer w.Flush()

	_ = w.Write([]string{
		"id", "hostname", "machine_type", "os_family", "os_version",
		"is_authorized", "is_managed", "environment", "owner",
		"discovery_source", "first_seen_at", "last_seen_at",
	})

	for _, a := range machines {
		_ = w.Write([]string{
			a.ID.String(),
			a.Hostname,
			string(a.MachineType),
			a.OSFamily,
			a.OSVersion,
			string(a.IsAuthorized),
			string(a.IsManaged),
			a.Environment,
			a.Owner,
			a.DiscoverySource,
			a.FirstSeenAt.Format("2006-01-02T15:04:05Z"),
			a.LastSeenAt.Format("2006-01-02T15:04:05Z"),
		})
	}
}

// ---------------------------------------------------------------------------
// HTML compliance report
// ---------------------------------------------------------------------------

// htmlReportData holds all data rendered by the HTML compliance template.
type htmlReportData struct {
	EventSummary      map[string]int
	LatestScan        *model.ScanRun
	GeneratedAt       string
	Version           string
	Machines          []model.Machine
	Frameworks        []complianceFramework
	TotalMachines     int
	NewMachines       int
	UpdatedMachines   int
	StaleMachines     int
	AuthorizedCount   int
	UnauthorizedCount int
	AuthUnknownCount  int
	ManagedCount      int
	UnmanagedCount    int
	MgmtUnknownCount  int
}

// complianceFramework describes compliance alignment for a single framework.
type complianceFramework struct {
	Name        string
	Control     string
	Description string
	Status      string // "Aligned", "Partial", "Not Aligned"
}

// assessCompliance evaluates compliance alignment based on the current machine
// inventory state. A framework is "Aligned" when the inventory has full
// coverage of classification and management data, "Partial" when some data
// is missing, and "Not Aligned" when the inventory is empty.
func assessCompliance(data *htmlReportData) []complianceFramework {
	// Compute a simple coverage score: fraction of machines that are both
	// classified (authorized/unauthorized) and managed/unmanaged.
	classifiedCount := data.AuthorizedCount + data.UnauthorizedCount
	managedClassified := data.ManagedCount + data.UnmanagedCount

	cisStatus := "Not Aligned"
	nistStatus := "Not Aligned"
	isoStatus := "Not Aligned"

	if data.TotalMachines > 0 {
		classifiedRatio := float64(classifiedCount) / float64(data.TotalMachines)
		managedRatio := float64(managedClassified) / float64(data.TotalMachines)

		if classifiedRatio >= 0.9 {
			cisStatus = "Aligned"
		} else if classifiedRatio > 0 {
			cisStatus = "Partial"
		}

		if classifiedRatio >= 0.9 && managedRatio >= 0.9 {
			nistStatus = "Aligned"
		} else if classifiedRatio > 0 || managedRatio > 0 {
			nistStatus = "Partial"
		}

		if classifiedRatio >= 0.9 && managedRatio >= 0.9 && data.UnauthorizedCount == 0 {
			isoStatus = "Aligned"
		} else if classifiedRatio > 0 || managedRatio > 0 {
			isoStatus = "Partial"
		}
	}

	return []complianceFramework{
		{
			Name:        "CIS Control 1",
			Control:     "Enterprise Asset Inventory",
			Description: "Actively manage all enterprise assets connected to the infrastructure",
			Status:      cisStatus,
		},
		{
			Name:        "NIST SP 1800-5",
			Control:     "IT Asset Management",
			Description: "Identify, track, and manage IT assets throughout their lifecycle",
			Status:      nistStatus,
		},
		{
			Name:        "ISO 27001 A.8",
			Control:     "Asset Management",
			Description: "Identify organizational assets and define appropriate protection responsibilities",
			Status:      isoStatus,
		},
	}
}

// formatHTMLReport generates a self-contained HTML compliance report.
func formatHTMLReport(ctx context.Context, st store.Store, machines []model.Machine, latestRun *model.ScanRun) error {
	// Query events for the event summary breakdown.
	events, err := st.ListEvents(ctx, store.EventFilter{Limit: 10000})
	if err != nil {
		return fmt.Errorf("list events for report: %w", err)
	}

	// Build classification counts.
	var authCount, unauthCount, authUnk int
	var mgdCount, unmgdCount, mgdUnk int
	for _, a := range machines {
		switch a.IsAuthorized {
		case model.AuthorizationAuthorized:
			authCount++
		case model.AuthorizationUnauthorized:
			unauthCount++
		case model.AuthorizationUnknown:
			authUnk++
		}
		switch a.IsManaged {
		case model.ManagedManaged:
			mgdCount++
		case model.ManagedUnmanaged:
			unmgdCount++
		case model.ManagedUnknown:
			mgdUnk++
		}
	}

	// Build event type counts.
	eventSummary := make(map[string]int)
	for _, ev := range events {
		eventSummary[string(ev.EventType)]++
	}

	data := htmlReportData{
		GeneratedAt:       timefmt.Format(time.Now()),
		Version:           version,
		TotalMachines:     len(machines),
		AuthorizedCount:   authCount,
		UnauthorizedCount: unauthCount,
		AuthUnknownCount:  authUnk,
		ManagedCount:      mgdCount,
		UnmanagedCount:    unmgdCount,
		MgmtUnknownCount:  mgdUnk,
		Machines:          machines,
		EventSummary:      eventSummary,
		LatestScan:        latestRun,
	}

	if latestRun != nil {
		data.NewMachines = latestRun.NewMachines
		data.UpdatedMachines = latestRun.UpdatedMachines
		data.StaleMachines = latestRun.StaleMachines
	}

	data.Frameworks = assessCompliance(&data)

	tmpl, err := template.New("report").Parse(htmlReportTemplate)
	if err != nil {
		return fmt.Errorf("parse HTML template: %w", err)
	}

	if err := tmpl.Execute(os.Stdout, data); err != nil {
		return fmt.Errorf("execute HTML report template: %w", err)
	}
	return nil
}

// htmlReportTemplate is the self-contained HTML compliance report template.
// It uses only inline CSS and no external resources.
const htmlReportTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kite Collector - Machine Compliance Report</title>
<style>
  *, *::before, *::after { box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    margin: 0; padding: 0; background: #f4f6f9; color: #1a1a2e;
    line-height: 1.6;
  }
  .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
  header {
    background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
    color: #fff; padding: 32px 24px; margin-bottom: 24px; border-radius: 8px;
  }
  header h1 { margin: 0 0 8px 0; font-size: 1.75rem; }
  header p { margin: 0; opacity: 0.85; font-size: 0.9rem; }
  .meta-row { display: flex; gap: 24px; flex-wrap: wrap; margin-top: 12px; }
  .meta-item { font-size: 0.85rem; opacity: 0.75; }
  .summary-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px; margin-bottom: 24px;
  }
  .stat-card {
    background: #fff; border-radius: 8px; padding: 20px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.08); text-align: center;
  }
  .stat-card .value { font-size: 2rem; font-weight: 700; color: #1a1a2e; }
  .stat-card .label { font-size: 0.8rem; text-transform: uppercase; color: #666; letter-spacing: 0.5px; }
  section { background: #fff; border-radius: 8px; padding: 24px; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
  section h2 { margin-top: 0; font-size: 1.25rem; border-bottom: 2px solid #e0e0e0; padding-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
  th { background: #f0f2f5; text-align: left; padding: 10px 12px; font-weight: 600; border-bottom: 2px solid #ddd; }
  td { padding: 8px 12px; border-bottom: 1px solid #eee; }
  tr:nth-child(even) td { background: #fafbfc; }
  tr:hover td { background: #f0f4ff; }
  .badge {
    display: inline-block; padding: 2px 10px; border-radius: 12px;
    font-size: 0.75rem; font-weight: 600; text-transform: uppercase;
  }
  .badge-green { background: #d4edda; color: #155724; }
  .badge-red { background: #f8d7da; color: #721c24; }
  .badge-yellow { background: #fff3cd; color: #856404; }
  .badge-blue { background: #d1ecf1; color: #0c5460; }
  .badge-gray { background: #e2e3e5; color: #383d41; }
  .compliance-status { font-weight: 600; }
  .status-aligned { color: #155724; }
  .status-partial { color: #856404; }
  .status-not-aligned { color: #721c24; }
  .classification-grid {
    display: grid; grid-template-columns: 1fr 1fr; gap: 24px;
  }
  @media (max-width: 640px) {
    .classification-grid { grid-template-columns: 1fr; }
    .summary-grid { grid-template-columns: repeat(2, 1fr); }
  }
  .bar-container { display: flex; height: 24px; border-radius: 4px; overflow: hidden; margin: 8px 0; }
  .bar-segment { display: flex; align-items: center; justify-content: center; font-size: 0.7rem; font-weight: 600; color: #fff; min-width: 2px; }
  .bar-green { background: #28a745; }
  .bar-red { background: #dc3545; }
  .bar-yellow { background: #ffc107; color: #333; }
  footer { text-align: center; padding: 16px; font-size: 0.8rem; color: #999; }
</style>
</head>
<body>
<div class="container">

<header>
  <h1>Machine Compliance Report</h1>
  <p>Kite Collector - Enterprise Machine Inventory and Compliance Assessment</p>
  <div class="meta-row">
    <span class="meta-item">Generated: {{.GeneratedAt}}</span>
    <span class="meta-item">Version: {{.Version}}</span>
    {{- if .LatestScan}}
    <span class="meta-item">Latest Scan: {{.LatestScan.StartedAt.Format "2006-01-02T15:04:05Z"}} ({{.LatestScan.Status}})</span>
    {{- end}}
  </div>
</header>

<div class="summary-grid">
  <div class="stat-card">
    <div class="value">{{.TotalMachines}}</div>
    <div class="label">Total Machines</div>
  </div>
  <div class="stat-card">
    <div class="value">{{.NewMachines}}</div>
    <div class="label">New Machines</div>
  </div>
  <div class="stat-card">
    <div class="value">{{.UpdatedMachines}}</div>
    <div class="label">Updated Machines</div>
  </div>
  <div class="stat-card">
    <div class="value">{{.StaleMachines}}</div>
    <div class="label">Stale Machines</div>
  </div>
  <div class="stat-card">
    <div class="value">{{.AuthorizedCount}}</div>
    <div class="label">Authorized</div>
  </div>
  <div class="stat-card">
    <div class="value">{{.UnauthorizedCount}}</div>
    <div class="label">Unauthorized</div>
  </div>
</div>

<section>
  <h2>Compliance Summary</h2>
  <table>
    <thead>
      <tr>
        <th>Framework</th>
        <th>Control</th>
        <th>Description</th>
        <th>Status</th>
      </tr>
    </thead>
    <tbody>
    {{range .Frameworks}}
      <tr>
        <td><strong>{{.Name}}</strong></td>
        <td>{{.Control}}</td>
        <td>{{.Description}}</td>
        <td>
          {{if eq .Status "Aligned"}}<span class="badge badge-green">Aligned</span>
          {{else if eq .Status "Partial"}}<span class="badge badge-yellow">Partial</span>
          {{else}}<span class="badge badge-red">Not Aligned</span>
          {{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>

<section>
  <h2>Classification Breakdown</h2>
  <div class="classification-grid">
    <div>
      <h3>Authorization State</h3>
      {{if gt .TotalMachines 0}}
      <div class="bar-container">
        {{if gt .AuthorizedCount 0}}<div class="bar-segment bar-green" style="flex:{{.AuthorizedCount}}">{{.AuthorizedCount}}</div>{{end}}
        {{if gt .UnauthorizedCount 0}}<div class="bar-segment bar-red" style="flex:{{.UnauthorizedCount}}">{{.UnauthorizedCount}}</div>{{end}}
        {{if gt .AuthUnknownCount 0}}<div class="bar-segment bar-yellow" style="flex:{{.AuthUnknownCount}}">{{.AuthUnknownCount}}</div>{{end}}
      </div>
      {{end}}
      <table>
        <tr><td><span class="badge badge-green">Authorized</span></td><td>{{.AuthorizedCount}}</td></tr>
        <tr><td><span class="badge badge-red">Unauthorized</span></td><td>{{.UnauthorizedCount}}</td></tr>
        <tr><td><span class="badge badge-yellow">Unknown</span></td><td>{{.AuthUnknownCount}}</td></tr>
      </table>
    </div>
    <div>
      <h3>Managed State</h3>
      {{if gt .TotalMachines 0}}
      <div class="bar-container">
        {{if gt .ManagedCount 0}}<div class="bar-segment bar-green" style="flex:{{.ManagedCount}}">{{.ManagedCount}}</div>{{end}}
        {{if gt .UnmanagedCount 0}}<div class="bar-segment bar-red" style="flex:{{.UnmanagedCount}}">{{.UnmanagedCount}}</div>{{end}}
        {{if gt .MgmtUnknownCount 0}}<div class="bar-segment bar-yellow" style="flex:{{.MgmtUnknownCount}}">{{.MgmtUnknownCount}}</div>{{end}}
      </div>
      {{end}}
      <table>
        <tr><td><span class="badge badge-green">Managed</span></td><td>{{.ManagedCount}}</td></tr>
        <tr><td><span class="badge badge-red">Unmanaged</span></td><td>{{.UnmanagedCount}}</td></tr>
        <tr><td><span class="badge badge-yellow">Unknown</span></td><td>{{.MgmtUnknownCount}}</td></tr>
      </table>
    </div>
  </div>
</section>

{{if .EventSummary}}
<section>
  <h2>Event Summary</h2>
  <table>
    <thead>
      <tr><th>Event Type</th><th>Count</th></tr>
    </thead>
    <tbody>
    {{range $type, $count := .EventSummary}}
      <tr>
        <td>{{$type}}</td>
        <td>{{$count}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>
{{end}}

<section>
  <h2>Machine Inventory</h2>
  <p>Total: {{.TotalMachines}} machines</p>
  <table>
    <thead>
      <tr>
        <th>Hostname</th>
        <th>Type</th>
        <th>OS</th>
        <th>Authorization</th>
        <th>Managed</th>
        <th>Source</th>
        <th>Owner</th>
        <th>Last Seen</th>
      </tr>
    </thead>
    <tbody>
    {{range .Machines}}
      <tr>
        <td>{{.Hostname}}</td>
        <td>{{.MachineType}}</td>
        <td>{{if .OSVersion}}{{.OSVersion}}{{else}}{{.OSFamily}}{{end}}</td>
        <td>
          {{if eq (printf "%s" .IsAuthorized) "authorized"}}<span class="badge badge-green">Authorized</span>
          {{else if eq (printf "%s" .IsAuthorized) "unauthorized"}}<span class="badge badge-red">Unauthorized</span>
          {{else}}<span class="badge badge-yellow">Unknown</span>
          {{end}}
        </td>
        <td>
          {{if eq (printf "%s" .IsManaged) "managed"}}<span class="badge badge-green">Managed</span>
          {{else if eq (printf "%s" .IsManaged) "unmanaged"}}<span class="badge badge-red">Unmanaged</span>
          {{else}}<span class="badge badge-yellow">Unknown</span>
          {{end}}
        </td>
        <td>{{.DiscoverySource}}</td>
        <td>{{.Owner}}</td>
        <td>{{.LastSeenAt.Format "2006-01-02T15:04:05Z"}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>

<footer>
  Kite Collector {{.Version}} &mdash; Report generated {{.GeneratedAt}}
</footer>

</div>
</body>
</html>
`

// ---------------------------------------------------------------------------
// dashboard command
// ---------------------------------------------------------------------------

func newDashboardCmd() *cobra.Command {
	var (
		dbPath        string
		addr          string
		certsDir      string
		cfgFile       string
		noBrowser     bool
		enableInstall bool
		withAgent     bool
		userMode      bool
	)

	// Smart defaults: paths point at the same OS-appropriate location the
	// installed service uses, so launching `kite-collector dashboard` on a
	// freshly-installed host opens the dashboard against the real DB rather
	// than spawning an empty ./kite.db in the current working directory.
	defaultDB := filepath.Join(installer.DetectDefaults().Options.CertsDir, "kite.db")
	defaultCerts := defaultKiteDataDir()

	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Open the browser-based dashboard (write-enabled by default)",
		Long: `Start the dashboard with install + agent capabilities enabled.

By default the dashboard runs in write-enabled mode:

  --enable-install  (default true)  POST /api/v1/agent/install runs the real
                                    OS install instead of returning a CLI hint.
  --with-agent      (default true)  Boots the full agent stack (engine, scan
                                    coordinator, OTLP streaming) behind the
                                    dashboard. "Run Scan" and the streaming
                                    toggle on /onboarding actually run.

Pass --enable-install=false to fall back to advisory-only install (the install
button shows the CLI command instead of executing it). Pass --with-agent=false
to open a read-only inspector that just renders the local SQLite database.

The --db and --certs-dir defaults point at the OS-appropriate locations the
installed service uses, so this command Just Works after install.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Mirror install's --user contract: when the operator passes
			// --user and did NOT explicitly override --certs-dir / --db,
			// re-resolve those defaults against the per-user paths so the
			// dashboard reads from the same location the user-mode
			// service writes to. Explicit overrides win, so an operator
			// can still mix-and-match if they really mean it.
			if userMode {
				if !cmd.Flag("certs-dir").Changed {
					certsDir = installer.DefaultCertsDir(true)
				}
				if !cmd.Flag("db").Changed {
					dbPath = filepath.Join(installer.DefaultCertsDir(true), "kite.db")
				}
			}
			printBrandBanner(cmd.ErrOrStderr(), version, commit)
			// Orientation banner — surfaces the listen URL + smart-default
			// install paths so operators in headless / SSH / --no-browser
			// sessions can see exactly what the dashboard will do before
			// they click anything. The banner adapts to the probed install
			// state: first-time operators get orientation copy, repeat
			// operators get a status report. Printed to stderr like the
			// brand banner so it doesn't interleave with structured JSON
			// logs on stdout.
			printDashboardLaunchBanner(cmd.ErrOrStderr(), dashboardLaunchInfo{
				Addr:          addr,
				DB:            dbPath,
				CertsDir:      certsDir,
				Reachability:  dashboardReachability(addr),
				State:         installer.Probe(installer.DetectDefaults().Options),
				EnableInstall: enableInstall,
				WithAgent:     withAgent,
				NoBrowser:     noBrowser,
			})

			// --with-agent boots the full agent + dashboard via runAgent.
			// That path already wires Coordinator, StreamController, and
			// (after this change) the real Installer, so the dashboard's
			// install/scan/stream buttons all work without further glue.
			if withAgent {
				ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
				defer cancel()
				if !noBrowser {
					go dashboard.OpenBrowser(dashboardLoginURL(addr))
				}
				return runAgent(ctx, cfgFile, dbPath, "", certsDir, "", addr, false, true, enableInstall)
			}

			// --with-agent=false: standalone inspector. We still inject the
			// real Installer when --enable-install is set so the operator
			// can perform the one-time install from the UI before the agent
			// runs for the first time.
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			sqlite.WarnIfPathIsSuspect(slog.Default(), dbPath)
			encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer func() { _ = encStore.Close() }()
			st := encStore.Store

			if err := st.Migrate(ctx); err != nil {
				return fmt.Errorf("migrate store: %w", err)
			}

			rc := dashboard.NewReportContext(ctx, st, dbPath, version, commit)

			logger := slog.Default()
			// Inspector mode: load config with defaults so the onboarding
			// page can show the OTLP endpoint from config (or the built-in
			// https://otel.vulnertrack.io default when no config file is
			// present). A load failure is not fatal here — the dashboard
			// still renders, just without a live endpoint.
			platformEndpoint := ""
			var oauth dashboard.OAuthOptions
			if inspectorCfg, loadErr := config.Load(""); loadErr == nil && inspectorCfg != nil {
				platformEndpoint = inspectorCfg.Streaming.OTLP.Endpoint
				oauth = dashboardOAuthOptions(inspectorCfg)
			}
			opts := dashboard.Options{
				AppVersion:       version,
				Commit:           commit,
				Date:             date,
				ConfigFile:       cfgFile,
				PlatformEndpoint: platformEndpoint,
				OAuth:            oauth,
				CertsDir:         certsDir,
			}
			if enableInstall {
				opts.Installer = newRealInstaller()
			}
			opts.TableSources = []store.TableSource{osquerydisc.NewTableSource()}
			srv := dashboard.Serve(addr, st, rc, logger, opts)

			go func() {
				logger.Info("standalone dashboard listening",
					"code", string(LogCodeDashboardListening),
					"addr", addr,
					"mode", dashboardModeLabel(withAgent, enableInstall),
					"with_agent", withAgent,
					"enable_install", enableInstall)
				if listenErr := srv.ListenAndServe(); listenErr != nil && listenErr != http.ErrServerClosed {
					logger.Error("standalone dashboard listener failed",
						"code", string(LogCodeDashboardListenerFailed),
						"error", listenErr,
						"addr", addr)
				}
			}()

			if !noBrowser {
				dashboard.OpenBrowser(dashboardLoginURL(addr))
			}

			<-ctx.Done()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutCancel()
			return srv.Shutdown(shutCtx)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", defaultDB,
		"path to SQLite database (defaults to the OS-appropriate path the installed service uses)")
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:9090", "listen address for the dashboard")
	cmd.Flags().StringVar(&certsDir, "certs-dir", defaultCerts,
		"directory containing agent.pem, agent-key.pem, ca.pem (OS-appropriate default)")
	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml",
		"path to agent config file (used when --with-agent is true)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "do not open a browser automatically")
	cmd.Flags().BoolVar(&enableInstall, "enable-install", true,
		"enable POST /api/v1/agent/install to run the real OS install (default true)")
	cmd.Flags().BoolVar(&withAgent, "with-agent", true,
		"boot the full agent stack (scan + OTLP streaming) behind the dashboard (default true)")
	cmd.Flags().BoolVar(&userMode, "user", false,
		"resolve --certs-dir and --db against the per-user install paths (mirrors `install --user`)")

	return cmd
}

// dashboardModeLabel returns the short mode tag the dashboard logs at boot
// so operators can grep the journal for "inspector" vs "advisory" instances
// without parsing the full flag set.
func dashboardModeLabel(withAgent, enableInstall bool) string {
	switch {
	case withAgent:
		return "agent"
	case enableInstall:
		return "inspector+install"
	default:
		return "inspector"
	}
}

func dashboardLoginURL(addr string) string {
	base := "http://" + dashboardBrowserAddr(addr)
	return base + "/kite-login?collector=" + url.QueryEscape(base)
}

func dashboardLoginURLWithWait(addr, waitID string) string {
	loginURL := dashboardLoginURL(addr)
	if strings.TrimSpace(waitID) == "" {
		return loginURL
	}
	return loginURL + "&wait_id=" + url.QueryEscape(waitID)
}

func dashboardOAuthOptions(cfg *config.Config) dashboard.OAuthOptions {
	if cfg == nil {
		return dashboard.OAuthOptions{}
	}
	return dashboard.OAuthOptions{
		SupabaseURL:      cfg.OAuth.SupabaseURL,
		SupabaseAnonKey:  cfg.OAuth.SupabaseAnonKey,
		TurnstileSiteKey: cfg.OAuth.TurnstileSiteKey,
		AuthorizeURL:     cfg.OAuth.AuthorizeURL,
		ClientID:         cfg.OAuth.ClientID,
		Scope:            cfg.OAuth.Scope,
		RedirectPath:     cfg.OAuth.RedirectPath,
	}
}

func dashboardBrowserAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

// ---------------------------------------------------------------------------
// double-click interactive menu (Windows Explorer / macOS Finder)
// ---------------------------------------------------------------------------

func runInteractiveMenu() {
	fmt.Println("╔══════════════════════════════════════╗")
	fmt.Println("║        kite-collector " + version + "          ║")
	fmt.Println("╠══════════════════════════════════════╣")
	fmt.Println("║  1) Run scan                         ║")
	fmt.Println("║  2) Open dashboard                   ║")
	fmt.Println("║  3) Show version                     ║")
	fmt.Println("║  4) Exit                             ║")
	fmt.Println("╚══════════════════════════════════════╝")
	fmt.Print("\nSelect [1-4]: ")

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return
	}

	switch strings.TrimSpace(scanner.Text()) {
	case "1":
		fmt.Println("\nStarting scan with defaults...")
		if err := runScan("kite-collector.yaml", nil, "table", "./kite.db", nil, false, false); err != nil {
			fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		}
	case "2":
		fmt.Println("\nStarting dashboard...")
		os.Args = []string{os.Args[0], "dashboard"}
		if err := newRootCmd().Execute(); err != nil {
			fmt.Fprintf(os.Stderr, "Dashboard error: %v\n", err)
		}
	case "3":
		fmt.Printf("kite-collector %s (commit %s, built %s)\n", version, commit, date)
	case "4":
		fmt.Println("Bye!")
	default:
		fmt.Println("Invalid selection.")
	}

	fmt.Print("\nPress Enter to close...")
	scanner.Scan()
}

// ---------------------------------------------------------------------------
// endpoints command
// ---------------------------------------------------------------------------

func newEndpointsCmd() *cobra.Command {
	var cfgFile string

	cmd := &cobra.Command{
		Use:        "endpoints",
		Deprecated: `it only echoed config (the failover manager was never wired); see "kite-collector status" — removal planned`,
		Short:      "Show status of all configured endpoints",
		Long:       `Display the health state, priority, routes, and last-seen time for each configured backend endpoint.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEndpoints(cfgFile)
		},
	}

	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to configuration file")
	return cmd
}

func runEndpoints(cfgFile string) error {
	logger := slog.Default()

	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	if len(cfg.Endpoints) == 0 {
		fmt.Println("No endpoints configured.")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tADDRESS\tPRIORITY\tROUTES\tTLS")
	for _, ep := range cfg.Endpoints {
		tlsStatus := "none"
		if ep.TLS.CertFile != "" {
			tlsStatus = "mTLS"
		} else if ep.TLS.Enabled {
			tlsStatus = "TLS"
		}
		routes := strings.Join(ep.Routes, ",")
		if routes == "" {
			routes = "(none)"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n",
			ep.Name, ep.Address, ep.Priority, routes, tlsStatus)
	}
	if flushErr := tw.Flush(); flushErr != nil {
		logger.Warn("endpoints-table writer flush failed",
			"code", string(LogCodeCLIFlushWriter),
			"error", flushErr)
	}
	return nil
}

// ---------------------------------------------------------------------------
// trust command
// ---------------------------------------------------------------------------

func newTrustCmd() *cobra.Command {
	var (
		cfgFile  string
		dataDir  string
		acceptFP bool
	)

	cmd := &cobra.Command{
		Use:        "trust <endpoint-name>",
		Deprecated: `TOFU pinning is not enforced by the agent's connections — removal planned`,
		Short:      "Manage TOFU certificate pinning for an endpoint",
		Long: `Reset the pinned server certificate fingerprint for the named endpoint.
This is required when the server's TLS certificate has been legitimately
rotated, causing a TOFU fingerprint mismatch.

Example:
  kite-collector trust primary --accept-new-fingerprint`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !acceptFP {
				return errors.New("use --accept-new-fingerprint to confirm")
			}
			return runTrust(args[0], cfgFile, dataDir)
		},
	}

	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to configuration file")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "override identity data directory")
	cmd.Flags().BoolVar(&acceptFP, "accept-new-fingerprint", false, "confirm fingerprint reset")

	return cmd
}

func runTrust(endpointName, cfgFile, dataDirOverride string) error {
	logger := slog.Default()

	cfg, err := config.Load(cfgFile)
	if err != nil {
		logger.Warn("config file load failed; falling back to built-in defaults",
			"code", string(LogCodeCLIConfigLoadFallback),
			"error", err,
			"config_path", cfgFile)
		cfg = &config.Config{}
		cfg.Identity.DataDir = "/var/lib/kite-collector"
	}

	dd := cfg.Identity.DataDir
	if dataDirOverride != "" {
		dd = dataDirOverride
	}

	credDir := filepath.Join(dd, endpointName)
	if err := endpoint.AcceptNewFingerprint(credDir, logger); err != nil {
		return fmt.Errorf("reset fingerprint: %w", err)
	}

	fmt.Printf("Fingerprint for %q reset. Next connection will pin the new server certificate.\n", endpointName)
	return nil
}

// ---------------------------------------------------------------------------
// enrollment helpers — invoked by `install` (sign-in flow or legacy token)
// ---------------------------------------------------------------------------

func newEnrollCmd() *cobra.Command {
	return newEnrollCmdWithDevice(runDeviceEnrollment)
}

func newEnrollCmdWithDevice(deviceEnroll func(io.Writer, string, string, string, bool) error) *cobra.Command {
	return newEnrollCmdWithFlows(deviceEnroll, runPlatformLoginEnroll)
}

func newEnrollCmdWithFlows(deviceEnroll func(io.Writer, string, string, string, bool) error, browserEnroll func(string, string, string, bool, bool) error) *cobra.Command {
	var (
		addr            string
		cfgFile         string
		noBrowser       bool
		agentCode       string
		token           string
		enrollmentToken string
		certsDir        string
		dbPath          string
		userMode        bool
		verbose         bool
	)

	defaultDB := filepath.Join(installer.DetectDefaults().Options.CertsDir, "kite.db")

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Enroll this collector with VulnerTrack",
		Long: `Enroll this collector with VulnerTrack.

The command opens the local browser flow when a graphical session, a system
URL launcher, and a browser are available. SSH, headless, container, and
browserless sessions automatically use the remote device-code flow. That flow
prints a public URL and temporary code to approve from another computer.

Non-interactive equivalents:
  --token <jwt>                     operator sign-in JWT (skips the browser)
  --enrollment-token <tok> --agent-code <code>
                                    scoped token → POST /pki/enroll/token
                                    (KITE_PKI_ENDPOINT overrides the PKI URL)

Examples:
  kite-collector enroll                       # automatically select local or remote login
  kite-collector enroll --agent-code kite-prod --enrollment-token <tok>`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			previousLogger := slog.Default()
			logOutput := io.Writer(io.Discard)
			if verbose {
				logOutput = cmd.ErrOrStderr()
			}
			enrollLogger := slog.New(slog.NewJSONHandler(logOutput, &slog.HandlerOptions{
				Level: slog.LevelDebug,
			})).With("run_id", uuid.Must(uuid.NewV7()).String())
			slog.SetDefault(enrollLogger)
			defer slog.SetDefault(previousLogger)

			if userMode && !cmd.Flag("db").Changed {
				dbPath = filepath.Join(installer.DefaultCertsDir(true), "kite.db")
			}
			hasAgentCode := strings.TrimSpace(agentCode) != ""
			hasToken := strings.TrimSpace(token) != ""
			hasEnrollToken := strings.TrimSpace(enrollmentToken) != ""
			runDeviceFlow := func() error {
				deviceCertsDir := filepath.Dir(dbPath)
				if cmd.Flag("certs-dir").Changed {
					deviceCertsDir = certsDir
				}
				return deviceEnroll(cmd.OutOrStdout(), agentCode, dbPath, deviceCertsDir, userMode)
			}

			// Non-interactive scoped-token path (headless / container):
			// POST /pki/enroll/token with the token in the body.
			if hasEnrollToken {
				if !hasAgentCode {
					return errors.New("--enrollment-token requires --agent-code")
				}
				return runEnrollWithTokenUsingLogger(agentCode, enrollmentToken, certsDir, enrollLogger)
			}
			if !hasToken {
				return runAutoEnroll(cmd.OutOrStdout(), runDeviceFlow, func() error {
					return browserEnroll(addr, dbPath, cfgFile, false, userMode)
				}, noBrowser)
			}
			// Non-interactive operator-JWT path.
			if hasAgentCode || hasToken {
				if !hasAgentCode || !hasToken {
					return errors.New("--agent-code and --token must be provided together for PKI enrollment")
				}
				return runEnrollUsingLogger(agentCode, token, certsDir, enrollLogger)
			}
			if cmd.Flag("certs-dir").Changed {
				if !cmd.Flag("db").Changed {
					dbPath = filepath.Join(certsDir, "kite.db")
				}
				if filepath.Clean(filepath.Dir(dbPath)) != filepath.Clean(certsDir) {
					return errors.New("browser enrollment requires --db to be inside --certs-dir")
				}
			}
			return browserEnroll(addr, dbPath, cfgFile, false, userMode)
		},
	}

	cmd.Flags().StringVar(&agentCode, "agent-code", "", "agent code assigned by the PKI server")
	cmd.Flags().StringVar(&token, "token", "", "operator sign-in JWT (skips the browser sign-in flow)")
	cmd.Flags().StringVar(&enrollmentToken, "enrollment-token", "",
		"scoped PKI enrollment token (headless; POST /pki/enroll/token). Requires --agent-code")
	cmd.Flags().StringVar(&certsDir, "certs-dir", defaultKiteDataDir(),
		fmt.Sprintf("directory to store certificates (e.g. %s/<agent-code>)", defaultKiteDataDir()))
	cmd.Flags().StringVar(&dbPath, "db", defaultDB,
		"path to SQLite database used by the local dashboard login flow")
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:9090", "listen address for the local dashboard login flow")
	cmd.Flags().StringVar(&cfgFile, "config", "kite-collector.yaml", "path to agent config file")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "use a device code instead of opening a local browser")
	cmd.Flags().BoolVar(&userMode, "user", false, "resolve --db against the per-user install paths")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show enrollment logs, including debug messages")

	return cmd
}

// runAutoEnroll is the flag-less sign-in `kite-collector enroll` and
// `kite-collector install` share: the local browser flow when this session
// can open one, otherwise (or on --no-browser, or when the local dashboard
// is not reachable) the remote device-code flow, which prints a URL and a
// temporary code to approve from any other computer.
func runAutoEnroll(out io.Writer, deviceFlow, browserFlow func() error, noBrowser bool) error {
	if noBrowser || !canOpenLocalBrowser() {
		return deviceFlow()
	}
	if err := browserFlow(); err != nil {
		if !errors.Is(err, errEnrollmentDashboardUnavailable) {
			return err
		}
		_, _ = fmt.Fprintln(out, "Local dashboard is unavailable; using remote browser sign-in instead.")
		return deviceFlow()
	}
	return nil
}

type platformEnrollDeps struct {
	transitionService func(bool) (string, error)
	openBrowser       func(string)
	waitDashboard     func(string, time.Duration) bool
}

var errEnrollmentDashboardUnavailable = errors.New("enrollment dashboard unavailable")

func runPlatformLoginEnroll(addr, dbPath, cfgFile string, noBrowser, userMode bool) error {
	return runPlatformLoginEnrollWithDeps(addr, dbPath, cfgFile, noBrowser, userMode, platformEnrollDeps{
		transitionService: transitionEnrolledService,
		openBrowser:       dashboard.OpenBrowser,
		waitDashboard:     waitForDashboard,
	})
}

func runPlatformLoginEnrollWithDeps(
	addr, dbPath, cfgFile string,
	noBrowser, userMode bool,
	deps platformEnrollDeps,
) error {
	waitID := uuid.Must(uuid.NewV7()).String()
	loginURL := dashboardLoginURLWithWait(addr, waitID)
	baseURL := "http://" + dashboardBrowserAddr(addr)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if dashboardReachable(loginURL) {
		// The browser must visit the local login URL first. That response sets
		// the HttpOnly OAuth state and PKCE-verifier cookies before redirecting
		// to VulnerTrack. Resolving the external redirect server-side skips
		// those browser cookies and guarantees a state mismatch on callback.
		printEnrollmentLaunch(loginURL, noBrowser)
		if !noBrowser {
			dashboard.OpenBrowser(loginURL)
		}
		if err := waitForDashboardEnrollment(ctx, baseURL, waitID); err != nil {
			return err
		}
		return completePlatformEnrollment(baseURL, noBrowser, userMode, deps)
	}

	sqlite.WarnIfPathIsSuspect(slog.Default(), dbPath)
	encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	storeOpen := true
	defer func() {
		if storeOpen {
			_ = encStore.Close()
		}
	}()

	st := encStore.Store
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate store: %w", err)
	}

	platformEndpoint := ""
	var oauth dashboard.OAuthOptions
	if cfg, loadErr := config.Load(cfgFile); loadErr == nil && cfg != nil {
		platformEndpoint = cfg.Streaming.OTLP.Endpoint
		oauth = dashboardOAuthOptions(cfg)
	} else if cfg, loadErr := config.Load(""); loadErr == nil && cfg != nil {
		platformEndpoint = cfg.Streaming.OTLP.Endpoint
		oauth = dashboardOAuthOptions(cfg)
	}

	rc := dashboard.NewReportContext(ctx, st, dbPath, version, commit)
	logger := slog.Default()
	srv := dashboard.Serve(addr, st, rc, logger, dashboard.Options{
		AppVersion:       version,
		Commit:           commit,
		Date:             date,
		ConfigFile:       cfgFile,
		PlatformEndpoint: platformEndpoint,
		OAuth:            oauth,
		CertsDir:         filepath.Dir(dbPath),
		TableSources:     []store.TableSource{osquerydisc.NewTableSource()},
	})

	go func() {
		logger.Info("enroll dashboard listening",
			"code", string(LogCodeDashboardListening),
			"addr", addr,
			"mode", "enroll")
		if listenErr := srv.ListenAndServe(); listenErr != nil && listenErr != http.ErrServerClosed {
			logger.Error("enroll dashboard listener failed",
				"code", string(LogCodeDashboardListenerFailed),
				"error", listenErr,
				"addr", addr)
		}
	}()

	if !waitForDashboard(loginURL, 3*time.Second) {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		return fmt.Errorf("%w at %s", errEnrollmentDashboardUnavailable, baseURL)
	}
	// Keep the first navigation local so the browser receives the OAuth state
	// and PKCE cookies before the dashboard redirects it to VulnerTrack.
	printEnrollmentLaunch(loginURL, noBrowser)
	if !noBrowser {
		dashboard.OpenBrowser(loginURL)
	}

	if waitErr := waitForDashboardEnrollment(ctx, baseURL, waitID); waitErr != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		return waitErr
	}

	closeErr := closeTemporaryEnrollmentResources(srv.Shutdown, encStore.Close)
	storeOpen = false
	if closeErr != nil {
		return closeErr
	}

	return completePlatformEnrollment(baseURL, noBrowser, userMode, deps)
}

func closeTemporaryEnrollmentResources(
	shutdown func(context.Context) error,
	closeStore func() error,
) error {
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()

	shutErr := shutdown(shutCtx)
	closeErr := closeStore()
	switch {
	case shutErr != nil && closeErr != nil:
		return fmt.Errorf(
			"shutdown temporary enrollment dashboard: %w",
			errors.Join(shutErr, fmt.Errorf("close enrollment store: %w", closeErr)),
		)
	case shutErr != nil:
		return fmt.Errorf("shutdown temporary enrollment dashboard: %w", shutErr)
	case closeErr != nil:
		return fmt.Errorf("close enrollment store before service start: %w", closeErr)
	default:
		return nil
	}
}

func completePlatformEnrollment(
	baseURL string,
	noBrowser, userMode bool,
	deps platformEnrollDeps,
) error {
	action, err := deps.transitionService(userMode)
	if err != nil {
		return fmt.Errorf("enrollment succeeded but service transition failed: %w", err)
	}

	printPlatformEnrollmentComplete(baseURL, action)
	if action != "" && !noBrowser &&
		deps.waitDashboard(strings.TrimRight(baseURL, "/")+"/machines", 10*time.Second) {
		deps.openBrowser(strings.TrimRight(baseURL, "/") + "/machines")
	}
	return nil
}

type enrolledServiceOps struct {
	status  func() (service.Status, error)
	start   func() error
	restart func() error
	// needsRoot is true when the installed service is a system-level
	// launchd daemon but the CLI runs unprivileged. launchctl then fails
	// with a cryptic "Expecting a LaunchAgents path … Load failed: 5",
	// so the transition stops early and asks for sudo instead.
	needsRoot bool
}

// errEnrollNeedsSudo explains why the post-enrollment service start was
// skipped and gives the one command that finishes the job. The
// certificate is already saved, so nothing has to be re-enrolled.
var errEnrollNeedsSudo = errors.New(
	"the Kite service is installed as a macOS system daemon (LaunchDaemon) " +
		"and only root can start it — your enrollment is saved, so finish with " +
		"`sudo kite-collector service restart`",
)

// isLaunchdUserDomainMismatch recognises launchctl refusing to load a
// LaunchDaemons plist from a non-root shell.
func isLaunchdUserDomainMismatch(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Expecting a LaunchAgents path")
}

func transitionEnrolledService(userMode bool) (string, error) {
	if installer.RunningInSnap() {
		// snapd owns the daemon, so the service-manager handle below would
		// report it as not installed and enrollment would leave it stopped.
		return transitionEnrolledServiceWithOps(snapServiceOps(context.Background()))
	}
	svc, _, err := newProgramService(svcOpts{userService: userMode})
	if err != nil {
		return "", fmt.Errorf("create service handle: %w", err)
	}
	return transitionEnrolledServiceWithOps(enrolledServiceOps{
		status:    svc.Status,
		start:     svc.Start,
		restart:   func() error { return service.Control(svc, "restart") },
		needsRoot: runtime.GOOS == "darwin" && !userMode && os.Geteuid() != 0,
	})
}

func transitionEnrolledServiceWithOps(ops enrolledServiceOps) (string, error) {
	status, statusErr := ops.status()
	if errors.Is(statusErr, service.ErrNotInstalled) {
		return "", nil
	}
	if statusErr != nil {
		return "", fmt.Errorf("query installed service: %w", statusErr)
	}
	if ops.needsRoot {
		return "", errEnrollNeedsSudo
	}

	if status == service.StatusRunning {
		if err := ops.restart(); err != nil {
			if isLaunchdUserDomainMismatch(err) {
				return "", fmt.Errorf("%w: %w", errEnrollNeedsSudo, err)
			}
			return "", fmt.Errorf("restart service: %w", err)
		}
		return "restarted", nil
	}
	if err := ops.start(); err != nil {
		if isLaunchdUserDomainMismatch(err) {
			return "", fmt.Errorf("%w: %w", errEnrollNeedsSudo, err)
		}
		return "", fmt.Errorf("start service: %w", err)
	}
	return "started", nil
}

// snapServiceOps controls the snap's daemon through snapctl, the only
// service control strict confinement allows from inside the snap. The
// Older snap releases shipped disabled, so start also enables the daemon
// when upgrading one of those installations.
func snapServiceOps(ctx context.Context) enrolledServiceOps {
	snapctl := func(args ...string) ([]byte, error) {
		out, err := exec.CommandContext(ctx, "snapctl", args...).CombinedOutput() // #nosec G204 -- fixed executable; arguments are constants
		if err != nil {
			return out, fmt.Errorf("snapctl %s: %w (%s)", strings.Join(args, " "), err, trimOutput(out))
		}
		return out, nil
	}
	return enrolledServiceOps{
		status: func() (service.Status, error) {
			out, err := snapctl("services", installer.SnapServiceName)
			if err != nil {
				return service.StatusUnknown, err
			}
			return parseSnapServiceStatus(out), nil
		},
		start: func() error {
			_, err := snapctl("start", "--enable", installer.SnapServiceName)
			return err
		},
		restart: func() error {
			_, err := snapctl("restart", installer.SnapServiceName)
			return err
		},
	}
}

// parseSnapServiceStatus reads the Current column of `snapctl services`:
//
//	Service                               Startup   Current   Notes
//	kite-collector.kite-collector-daemon  disabled  inactive  -
func parseSnapServiceStatus(out []byte) service.Status {
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == installer.SnapServiceName && fields[2] == "active" {
			return service.StatusRunning
		}
	}
	return service.StatusStopped
}

func printPlatformEnrollmentComplete(baseURL, serviceAction string) {
	_ = printEnrollmentSuccess(os.Stdout, enrollmentSuccessDetails{
		serviceAction: serviceAction,
		dashboardURL:  baseURL,
	})
}

func printEnrollmentLaunch(launchURL string, noBrowser bool) {
	if noBrowser {
		fmt.Println("Open this URL in your browser:")
	} else {
		fmt.Println("Opened VulnerTrack authorization in your browser:")
	}
	fmt.Println()
	fmt.Println(launchURL)
}

func dashboardReachable(rawURL string) bool {
	client := http.Client{
		Timeout:   750 * time.Millisecond,
		Transport: useragent.Wrap(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil) // #nosec G107 -- URL is derived from the local dashboard listen address.
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

func waitForDashboard(rawURL string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if dashboardReachable(rawURL) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func waitForDashboardEnrollment(ctx context.Context, baseURL, waitID string) error {
	waitURL := strings.TrimRight(baseURL, "/") + "/api/v1/enrollment/wait/" + url.PathEscape(waitID)
	client := http.Client{
		Timeout:   2 * time.Second,
		Transport: useragent.Wrap(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		complete, err := dashboardEnrollmentWaitComplete(ctx, client, waitURL)
		if err == nil && complete {
			return nil
		}

		select {
		case <-ctx.Done():
			return errors.New("enrollment wait canceled")
		case <-ticker.C:
		}
	}
}

func dashboardEnrollmentWaitComplete(ctx context.Context, client http.Client, waitURL string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, waitURL, nil)
	if err != nil {
		return false, fmt.Errorf("build wait request: %w", err)
	}
	resp, err := client.Do(req) // #nosec G107 -- URL is derived from the local dashboard listen address.
	if err != nil {
		return false, fmt.Errorf("call wait endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	var payload struct {
		Complete bool `json:"complete"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return false, fmt.Errorf("decode wait response: %w", err)
	}
	return payload.Complete, nil
}

func newUnenrollCmd() *cobra.Command {
	var (
		dbPath      string
		identityDir string
		userMode    bool
	)

	defaultDB := filepath.Join(installer.DetectDefaults().Options.CertsDir, "kite.db")

	cmd := &cobra.Command{
		Use:   "unenroll",
		Short: "Remove the local VulnerTrack enrollment",
		Long: `Remove the local VulnerTrack platform identity from the collector database.

This resets the browser-based Kite/VulnerTrack login state so the next
` + "`kite-collector enroll`" + ` run asks you to sign in again. It does not remove PKI
certificates or unregister the OS service.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if userMode && !cmd.Flag("db").Changed {
				dbPath = filepath.Join(installer.DefaultCertsDir(true), "kite.db")
			}
			return runPlatformUnenroll(dbPath, identityDir)
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", defaultDB, "path to SQLite database")
	cmd.Flags().StringVar(&identityDir, "identity-dir", "", "identity data directory used to decrypt the database")
	cmd.Flags().BoolVar(&userMode, "user", false, "resolve --db against the per-user install paths")
	return cmd
}

func runPlatformUnenroll(dbPath, identityDir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	encStore, err := openSQLiteStore(dbPath, config.IdentityConfig{DataDir: identityDir})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = encStore.Close() }()

	st := encStore.Store
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate store: %w", err)
	}
	sqliteStore, ok := st.(*sqlite.SQLiteStore)
	if !ok {
		return errors.New("unenroll requires sqlite store")
	}
	if err := sqliteStore.DeleteEnrolledIdentity(ctx); err != nil {
		return fmt.Errorf("delete enrolled identity: %w", err)
	}
	fmt.Println("Local VulnerTrack enrollment removed.")
	return nil
}

func runEnroll(agentCode, token, certsDir string) error {
	runID := uuid.Must(uuid.NewV7()).String()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{})).With("run_id", runID)
	return runEnrollUsingLogger(agentCode, token, certsDir, logger)
}

func runEnrollUsingLogger(agentCode, token, certsDir string, logger *slog.Logger) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	client := enrollment.NewClient(logger)
	result, err := client.Enroll(ctx, agentCode, token)
	if err != nil {
		return fmt.Errorf("enrollment failed: %w", err)
	}

	if result.Status == "pending" {
		logger.Info(
			"enrollment request submitted; awaiting server approval",
			"code", string(LogCodeEnrollRequestSubmitted),
			"agent_code", agentCode,
			"status", result.Status,
		)
		return nil
	}

	if err := enrollment.StoreCertificates(certsDir, result); err != nil {
		return fmt.Errorf("store certificates: %w", err)
	}

	// PKI binds the enrolling operator into the issued certificate (Subject
	// OU user UUID + rfc822 SAN email); surface it so the enrollment record
	// says who enrolled this agent. The email is PII — log only its digest.
	userID, userEmail := telresource.UserFromCertPEM(result.ClientCertificate)
	logger.Info(
		"enrollment complete; certificate issued",
		"code", string(LogCodeEnrollComplete),
		"agent_code", agentCode,
		"status", result.Status,
		"certificate_id", result.CertificateID,
		"user_id", userID,
		"user_email_sha256", telresource.HashEmail(userEmail),
		"expires", result.CertificateExpires,
	)
	return nil
}

// runEnrollWithToken enrolls using a scoped PKI enrollment token (the headless
// path: POST /pki/enroll/token, token in the body, no operator JWT). This is
// the same mechanism the compose kite-enroll service uses; the PKI base URL is
// overridable via KITE_PKI_ENDPOINT for self-hosted deployments.
func runEnrollWithToken(agentCode, enrollmentToken, certsDir string) error {
	runID := uuid.Must(uuid.NewV7()).String()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{})).With("run_id", runID)
	return runEnrollWithTokenUsingLogger(agentCode, enrollmentToken, certsDir, logger)
}

func runEnrollWithTokenUsingLogger(agentCode, enrollmentToken, certsDir string, logger *slog.Logger) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	client := enrollment.NewClient(logger)
	result, err := client.EnrollWithToken(ctx, agentCode, enrollmentToken)
	if err != nil {
		return fmt.Errorf("enrollment failed: %w", err)
	}
	if err := enrollment.StoreCertificates(certsDir, result); err != nil {
		return fmt.Errorf("store certificates: %w", err)
	}
	logger.Info(
		"enrollment complete; certificate issued",
		"code", string(LogCodeEnrollComplete),
		"agent_code", agentCode,
		"status", result.Status,
		"certificate_id", result.CertificateID,
		"expires", result.CertificateExpires,
	)
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func promptLine(out io.Writer, in *bufio.Reader, label string) string {
	_, _ = fmt.Fprint(out, label)
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

// isHeadless reports whether this host likely has no browser to open — a
// server / container / bare SSH session. On Linux/BSD that is the absence of
// an X11 or Wayland display; on macOS/Windows a desktop is assumed present.
// Used to pick the interactive input flow over a browser auto-open.
func isHeadless() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != "" {
		return true
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		return false
	default:
		return os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == ""
	}
}

// canOpenLocalBrowser verifies the prerequisites used by dashboard.OpenBrowser.
// SSH is deliberately treated as remote even when X forwarding is configured:
// device authorization should happen in the operator's own browser.
func canOpenLocalBrowser() bool {
	if isHeadless() {
		return false
	}

	switch runtime.GOOS {
	case "darwin":
		_, err := exec.LookPath("open")
		return err == nil
	case "windows":
		return true // dashboard.OpenBrowser uses the Windows ShellExecute API.
	default:
		if _, err := exec.LookPath("xdg-open"); err != nil {
			return false
		}
		for _, browser := range []string{
			"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
			"firefox", "brave-browser", "microsoft-edge", "microsoft-edge-stable",
		} {
			if _, err := exec.LookPath(browser); err == nil {
				return true
			}
		}
		return browserFromEnvAvailable(os.Getenv("BROWSER"))
	}
}

func browserFromEnvAvailable(value string) bool {
	for candidate := range strings.SplitSeq(value, ":") {
		fields := strings.Fields(candidate)
		if len(fields) == 0 {
			continue
		}
		name := strings.ReplaceAll(fields[0], "%s", "")
		if name != "" {
			if _, err := exec.LookPath(name); err == nil {
				return true
			}
		}
	}
	return false
}

// oauthSignIn runs the interactive OAuth authorization-code + PKCE flow
// (copy/paste code, Claude Code style) and returns the short-lived access
// token. The token lives only in memory: the caller presents it once as the
// enrollment credential and discards it. The pasted code is single-use,
// expires in minutes, and is useless without the PKCE verifier this process
// holds, so nothing durable or secret ever crosses the clipboard.
func oauthSignIn(cmd *cobra.Command, cfg enrollment.OAuthConfig) (string, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return "", errors.New("--issuer and --client-id are required for sign-in (or set KITE_OAUTH_ISSUER / KITE_OAUTH_CLIENT_ID)")
	}

	pkce, err := enrollment.NewPKCE()
	if err != nil {
		return "", fmt.Errorf("generate PKCE: %w", err)
	}
	state, err := enrollment.NewState()
	if err != nil {
		return "", fmt.Errorf("generate OAuth state: %w", err)
	}
	authURL, err := cfg.AuthorizeURL(pkce.Challenge, state)
	if err != nil {
		return "", fmt.Errorf("build authorize URL: %w", err)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "\nTo connect this collector to Vulnertrack, open this URL in any browser:\n\n    %s\n\nSign in, approve the collector, then paste the code the browser shows.\n\n", authURL)
	_, _ = fmt.Fprint(out, "Paste code here: ")

	line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read code: %w", err)
	}
	code := strings.TrimSpace(line)
	// Forgiving paste: accept the full redirect URL as well as the bare code.
	if parsed, perr := url.Parse(code); perr == nil && parsed.Query().Get("code") != "" {
		if s := parsed.Query().Get("state"); s != "" && s != state {
			return "", errors.New("state mismatch — the pasted URL belongs to a different sign-in attempt; run install again")
		}
		code = parsed.Query().Get("code")
	}
	if code == "" {
		return "", errors.New("no code entered")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	exchangeCtx, cancelExchange := context.WithTimeout(ctx, 30*time.Second)
	defer cancelExchange()

	tok, err := enrollment.NewOAuthClient().ExchangeCode(exchangeCtx, cfg, code, pkce.Verifier)
	if err != nil {
		return "", fmt.Errorf("code exchange failed: %w", err)
	}

	slog.Default().Info(
		"sign-in complete; presenting JWT to PKI server for certificate issuance",
		"code", string(LogCodeLoginTokenAcquired),
		"issuer", cfg.Issuer,
	)
	return tok.AccessToken, nil
}

// ---------------------------------------------------------------------------
// check-otlp command
// ---------------------------------------------------------------------------

// defaultKiteDataDir returns the platform-appropriate default data directory
// for CLI-invoked subcommands (enroll, check, agent, stream, check-otlp).
//
// XDG_DATA_HOME is honoured regardless of OS as the user-context signal:
// when set, the caller is opting into a per-user store. Otherwise we fall
// back to the OS-appropriate *system* default from defaultCertsDir, which
// keeps Windows out of the Unix /var/lib/... bucket that doesn't exist there.
//
// Resolved defaults:
//
//   - XDG_DATA_HOME set        -> defaultCertsDir(true)  (per-user resolver)
//   - Linux, no XDG            -> /var/lib/kite-collector
//   - Windows, no XDG          -> %ProgramData%\kite-collector
//   - macOS / BSDs, no XDG     -> /var/lib/kite-collector (same as Linux)
//
// CLI flags expose this as the default for --certs-dir; operators can always
// pass --certs-dir explicitly to override.
func defaultKiteDataDir() string {
	if os.Getenv("XDG_DATA_HOME") != "" {
		return defaultCertsDir(true)
	}
	return defaultCertsDir(false)
}

// resolveAgentDBPath keeps managed-service invocations safe when an older
// service registration omitted --db. An empty SQLite path otherwise resolves
// to the process working directory and leaves the encrypted working database
// in tmpfs without a valid persistent destination.
func resolveAgentDBPath(dbPath, certsDir string) string {
	if strings.TrimSpace(dbPath) != "" {
		return dbPath
	}
	if strings.TrimSpace(certsDir) != "" {
		return filepath.Join(certsDir, "kite.db")
	}
	return "kite.db"
}

// currentOSUser returns the login username stamped into scan_runs.triggered_by
// for CLI invocations. Falls back to "" when the OS cannot resolve the
// caller (chrooted builds, degraded nsswitch) — a NULL column is preferable
// to a misleading default like "unknown".
func currentOSUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return ""
}

// otlpProbeProtection is the payload protection the otlp-ping stage
// applies, so the probe reaches the receiver in the shape the agent's
// telemetry does. The zero value sends plain OTLP/JSON; err records why
// the configured protection could not be built.
type otlpProbeProtection struct {
	err    error
	sealer *envelope.Sealer
	mode   emitter.ProtectionMode
}

type otlpCheckStage struct {
	Name  string `json:"stage"`
	Error string `json:"error,omitempty"`
	DurMS int64  `json:"duration_ms"`
	OK    bool   `json:"ok"`
}

func newCheckOTLPCmd() *cobra.Command {
	var (
		otlpEndpoint string
		otlpCertsDir string
		otlpTimeout  time.Duration
		otlpJSONOut  bool
	)

	cmd := &cobra.Command{
		Use:        "check-otlp",
		Deprecated: `use "kite-collector doctor" (alias: check) — the same probes plus service, config, database, and certificate checks`,
		Short:      "Test connectivity to the OTLP collector",
		Long: `Run three staged connectivity checks against the OTLP collector:

  1. tcp-dial      — verify the host:port is reachable
  2. tls-handshake — complete mTLS handshake using enroll certificates
  3. otlp-ping     — POST a minimal log record and expect HTTP 2xx

Point --certs-dir at the directory written by the enroll command
(e.g. /var/lib/kite-collector/<agent-code>). Omit it to skip mTLS.

Example:
  kite-collector check-otlp --certs-dir /var/lib/kite-collector/kite-agent-prod`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheckOTLP(otlpEndpoint, otlpCertsDir, otlpTimeout, otlpJSONOut)
		},
	}

	cmd.Flags().StringVar(&otlpEndpoint, "endpoint", "https://otel.vulnertrack.io", "OTLP HTTP endpoint")
	cmd.Flags().StringVar(&otlpCertsDir, "certs-dir", defaultKiteDataDir(),
		fmt.Sprintf("directory containing agent.pem, agent-key.pem, ca.pem (e.g. %s/<agent-code>)", defaultKiteDataDir()))
	cmd.Flags().DurationVar(&otlpTimeout, "timeout", 10*time.Second, "per-stage timeout")
	cmd.Flags().BoolVar(&otlpJSONOut, "json", false, "emit results as JSON array")

	return cmd
}

func runCheckOTLP(endpoint, certsDir string, timeout time.Duration, jsonOut bool) error {
	stages, err := collectOTLPStages(endpoint, certsDir, timeout, otlpProbeProtection{})
	if err != nil {
		return err
	}
	return printOTLPResults(stages, jsonOut)
}

// collectOTLPStages runs the staged connectivity probes (tcp-dial,
// tls-handshake, otlp-ping) and returns their results, stopping after the
// first failed stage. Hard setup errors (bad endpoint URL, unreadable certs)
// are returned as an error instead of a stage result. Shared by the doctor
// command and the deprecated check-otlp command.
func collectOTLPStages(endpoint, certsDir string, timeout time.Duration, protect otlpProbeProtection) ([]otlpCheckStage, error) {
	certFile := filepath.Join(certsDir, "agent.pem")
	keyFile := filepath.Join(certsDir, "agent-key.pem")
	caFile := filepath.Join(certsDir, "ca.pem")

	_, certErr := os.Stat(certFile)
	useTLS := certErr == nil

	// Parse host:port from the endpoint URL for the TCP and TLS stages.
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint %q: %w", endpoint, err)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	stages := make([]otlpCheckStage, 0, 3)

	// ── Stage 1: TCP dial ──────────────────────────────────────────────────
	var tcpConn net.Conn
	{
		start := time.Now()
		dialCtx, dialCancel := context.WithTimeout(context.Background(), timeout)
		defer dialCancel()
		c, dialErr := (&net.Dialer{}).DialContext(dialCtx, "tcp", host)
		ms := time.Since(start).Milliseconds()
		s := otlpCheckStage{Name: "tcp-dial", DurMS: ms}
		if dialErr != nil {
			s.Error = dialErr.Error()
		} else {
			s.OK = true
			tcpConn = c
		}
		stages = append(stages, s)
		if !s.OK {
			return stages, nil
		}
	}

	// ── Stage 2: TLS handshake ─────────────────────────────────────────────
	{
		start := time.Now()
		var handshakeErr error

		if useTLS {
			tlsCfg, buildErr := otlpBuildTLSConfig(certFile, keyFile, caFile)
			if buildErr != nil {
				_ = tcpConn.Close()
				return nil, fmt.Errorf("build TLS config: %w", buildErr)
			}
			tlsCfg.ServerName = u.Hostname()
			tlsConn := tls.Client(tcpConn, tlsCfg)
			_ = tlsConn.SetDeadline(time.Now().Add(timeout))
			hsCtx, hsCancel := context.WithTimeout(context.Background(), timeout)
			defer hsCancel()
			handshakeErr = tlsConn.HandshakeContext(hsCtx)
			_ = tlsConn.Close()
		} else {
			// No mTLS — close the raw connection; we'll open a fresh one for OTLP.
			_ = tcpConn.Close()
		}

		ms := time.Since(start).Milliseconds()
		s := otlpCheckStage{Name: "tls-handshake", DurMS: ms}
		if !useTLS {
			s.OK = true
			s.Error = "skipped (no --certs-dir provided)"
		} else if handshakeErr != nil {
			msg := handshakeErr.Error()
			if strings.Contains(msg, "ECDSA verification failure") ||
				strings.Contains(msg, "certificate signed by unknown authority") {
				msg += " — CA mismatch: the PKI CA was likely rotated; re-enroll this agent with 'kite-collector install --agent-code <code>'"
			}
			s.Error = msg
		} else {
			s.OK = true
		}
		stages = append(stages, s)
		if !s.OK {
			return stages, nil
		}
	}

	// ── Stage 3: OTLP ping (single-shot, no retries) ──────────────────────
	{
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		transport := http.DefaultTransport.(*http.Transport).Clone()
		if useTLS {
			tlsCfg, buildErr := otlpBuildTLSConfig(certFile, keyFile, caFile)
			if buildErr != nil {
				return nil, fmt.Errorf("build TLS config for ping: %w", buildErr)
			}
			transport.TLSClientConfig = tlsCfg
		}
		client := &http.Client{Transport: useragent.Wrap(transport), Timeout: timeout}

		// Minimal OTLP logs payload — one log record so the collector accepts it.
		pingURL := strings.TrimRight(endpoint, "/") + "/v1/logs"
		now := strconv.FormatInt(time.Now().UnixNano(), 10)
		payload := map[string]any{
			"resourceLogs": []any{
				map[string]any{
					"resource": map[string]any{
						"attributes": []any{
							map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "kite-collector"}},
						},
					},
					"scopeLogs": []any{
						map[string]any{
							"scope": map[string]any{"name": "check-otlp"},
							"logRecords": []any{
								map[string]any{
									"timeUnixNano":         now,
									"observedTimeUnixNano": now,
									"severityNumber":       9,
									"severityText":         "INFO",
									"body":                 map[string]any{"stringValue": "connectivity test"},
								},
							},
						},
					},
				},
			},
		}
		body, _ := json.Marshal(payload)
		start := time.Now()
		s := otlpCheckStage{Name: "otlp-ping"}
		if protect.err != nil {
			s.Error = "payload protection: " + protect.err.Error()
			return append(stages, s), nil
		}
		// Sealing fetches the receiver's JWKS, so it is timed with the POST.
		req, reqErr := emitter.NewProtectedRequest(ctx, protect.sealer, protect.mode, pingURL, body)
		if reqErr != nil {
			s.DurMS = time.Since(start).Milliseconds()
			s.Error = reqErr.Error()
			return append(stages, s), nil
		}
		resp, pingErr := client.Do(req)
		s.DurMS = time.Since(start).Milliseconds()

		if pingErr != nil {
			s.Error = pingErr.Error()
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				s.OK = true
			} else {
				s.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		}
		stages = append(stages, s)
	}

	return stages, nil
}

// otlpSigningKey picks the credential every protected OTLP body is signed
// with. The mTLS client certificate wins when one is configured — the
// same agent.pem / agent-key.pem the transport presents — so "the cert
// signs the payload" holds literally and the receiver verifies against
// the x5c chain it already trusts, with no key registry. Without a
// certificate the identity.json Ed25519 key signs instead and the
// receiver must know the agent's public key by agent ID.
//
// feature names the config surface that asked for protection, so a
// misconfigured agent says which switch it cannot honour.
func otlpSigningKey(otlp config.OTLPConfig, id *identity.Identity, feature string, logger *slog.Logger) (envelope.SigningKey, error) {
	switch {
	case otlp.TLS.CertFile != "" && otlp.TLS.KeyFile != "":
		key, err := envelope.LoadSigningKey(otlp.TLS.CertFile, otlp.TLS.KeyFile)
		if err != nil {
			return envelope.SigningKey{}, fmt.Errorf("load client certificate signing key: %w", err)
		}
		return key, nil
	case id != nil:
		key, err := envelope.SigningKeyFromEd25519(id.PrivateKey, id.AgentID.String())
		if err != nil {
			return envelope.SigningKey{}, fmt.Errorf("identity signing key: %w", err)
		}
		logger.Warn("OTLP payload signing with identity key: no client certificate configured under streaming.otlp.tls, "+
			"so signatures carry no x5c chain and the receiver must know this agent's public key",
			"code", string(LogCodeTelemetryEnvelopeIdentitySigner),
			"agent_id", id.AgentID.String())
		return key, nil
	default:
		return envelope.SigningKey{}, fmt.Errorf(
			"%s is enabled but neither streaming.otlp.tls cert/key nor an agent identity is available to sign with", feature)
	}
}

// buildOTLPProtection resolves streaming.otlp.encryption / signing into the
// sealer and wire mode the emitter applies (RFC-0072 §4.8): sign with the
// enrolled client certificate (x5c travels with the signature so the
// receiver needs no key registry), falling back to the identity.json
// Ed25519 key when no certificate is configured. The two modes are
// mutually exclusive and config validation has already rejected enabling
// both. Neither enabled returns a nil sealer: plain OTLP/JSON.
func buildOTLPProtection(otlp config.OTLPConfig, id *identity.Identity, logger *slog.Logger) (*envelope.Sealer, emitter.ProtectionMode, error) {
	switch {
	case otlp.Encryption.Enabled:
		sealer, err := buildOTLPSealer(otlp, id, logger)
		if err != nil {
			return nil, "", fmt.Errorf("create OTLP envelope: %w", err)
		}
		return sealer, emitter.ProtectionEnvelope, nil
	case otlp.Signing.Enabled:
		signer, err := buildOTLPSigner(otlp, id, logger)
		if err != nil {
			return nil, "", fmt.Errorf("create OTLP signer: %w", err)
		}
		return signer, emitter.ProtectionDetached, nil
	}
	return nil, emitter.ProtectionNone, nil
}

// useEnrolledTLS points otlp at the enrollment certificates in certsDir
// when they exist: the credentials the agent presents for mTLS and signs
// protected payloads with.
func useEnrolledTLS(otlp *config.OTLPConfig, certsDir string) {
	if _, err := os.Stat(filepath.Join(certsDir, "agent.pem")); err != nil {
		return
	}
	otlp.TLS.Enabled = true
	otlp.TLS.CertFile = filepath.Join(certsDir, "agent.pem")
	otlp.TLS.KeyFile = filepath.Join(certsDir, "agent-key.pem")
	otlp.TLS.CAFile = filepath.Join(certsDir, "ca.pem")
}

// buildOTLPSigner constructs the sign-only credential for
// streaming.otlp.signing: bodies stay plain OTLP/JSON and each carries a
// detached JWS proving which certificate produced those exact bytes.
// Authenticity and integrity without confidentiality, and without
// requiring anything of the receiver — an OTLP collector that knows
// nothing about signatures still ingests the batch.
func buildOTLPSigner(otlp config.OTLPConfig, id *identity.Identity, logger *slog.Logger) (*envelope.Sealer, error) {
	key, err := otlpSigningKey(otlp, id, "streaming.otlp.signing", logger)
	if err != nil {
		return nil, err
	}
	var opts []envelope.Option
	if otlp.Signing.OmitCertificateChain {
		opts = append(opts, envelope.WithoutCertificateChain())
	}
	signer, err := envelope.NewSigner(key, opts...)
	if err != nil {
		return nil, fmt.Errorf("payload signer: %w", err)
	}
	logger.Info("OTLP payload signing configured; every body carries a detached JWS over its exact bytes",
		"code", string(LogCodeTelemetrySigningConfigured),
		"signer_kid", signer.SignerKeyID(),
		"signer_alg", signer.Algorithm(),
		"signer_x5c", signer.SignsWithCertificate(),
		"header", emitter.HeaderEnvelopeSignature)
	return signer, nil
}

// buildOTLPSealer constructs the RFC-0072 §4.8 envelope sealer for the
// streaming.otlp path: the body is signed and then encrypted to the
// receiver's JWK, so the payload is confidential as well as authentic.
func buildOTLPSealer(otlp config.OTLPConfig, id *identity.Identity, logger *slog.Logger) (*envelope.Sealer, error) {
	enc := otlp.Encryption
	key, err := otlpSigningKey(otlp, id, "streaming.otlp.encryption", logger)
	if err != nil {
		return nil, err
	}

	jwks := envelope.NewJWKSClient(enc.ServerJWKURL, logger)
	sealer, err := envelope.NewSealer(key, jwks)
	if err != nil {
		return nil, fmt.Errorf("envelope sealer: %w", err)
	}
	logger.Info("OTLP envelope configured; payloads are JWS-signed and JWE-encrypted end to end",
		"code", string(LogCodeTelemetryEnvelopeConfigured),
		"signer_kid", sealer.SignerKeyID(),
		"signer_alg", sealer.Algorithm(),
		"signer_x5c", sealer.SignsWithCertificate(),
		"server_jwk_url", enc.ServerJWKURL,
		"key_algorithm", config.EnvelopeKeyAlgorithm,
		"content_encryption", config.EnvelopeContentEncryption)
	return sealer, nil
}

// otlpBuildTLSConfig builds a *tls.Config that works for both public-CA
// servers (e.g. otel.vulnertrack.io behind Cloudflare) and private-PKI
// servers (otelcol with a cert issued for an internal name like "otelcol").
//
// Verification strategy — strictest check that succeeds:
//  1. Full standard TLS: system roots + private CA, hostname match.
//     Passes for public certs and for private certs whose SAN includes the domain.
//  2. CA-chain only: system roots + private CA, no hostname check.
//     Fallback for private PKI certs issued for internal names.
//  3. Reject — neither check passed.
//
// The client cert (from enrollment) is always presented for mTLS.
func otlpBuildTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	// Build trusted pool: system roots extended with our private CA.
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if caFile != "" {
		caPEM, readErr := os.ReadFile(caFile) //#nosec G304 -- caFile is from trusted CLI flag / config
		if readErr != nil {
			return nil, fmt.Errorf("read CA %q: %w", caFile, readErr)
		}
		pool.AppendCertsFromPEM(caPEM)
	}

	tlsCfg := &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no certificate")
			}
			intermediates := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				intermediates.AddCert(c)
			}

			// Pass 1: full verification — hostname + CA chain.
			// Handles public certs (Cloudflare, Let's Encrypt, etc.).
			if _, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName:       cs.ServerName,
				Roots:         pool,
				Intermediates: intermediates,
			}); err == nil {
				return nil
			}

			// Pass 2: CA-chain only — private PKI cert issued for an internal
			// name (e.g. "otelcol") that doesn't match the public domain.
			// Identity is proven by mutual cert exchange; hostname is not needed.
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			})
			if err != nil {
				return fmt.Errorf("verify peer certificate: %w", err)
			}
			return nil
		},
	}

	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

// printOTLPResults writes the check results as a table or JSON.
// Returns a non-nil error only when at least one stage failed.
func printOTLPResults(stages []otlpCheckStage, jsonOut bool) error {
	allOK := true
	for _, s := range stages {
		if !s.OK {
			allOK = false
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(stages)
	} else {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "STAGE\tOK\tDURATION_MS\tDETAIL")
		for _, s := range stages {
			ok := "✓"
			if !s.OK {
				ok = "✗"
			}
			detail := s.Error
			if detail == "" {
				detail = "-"
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", s.Name, ok, s.DurMS, detail)
		}
		_ = w.Flush()
	}

	if !allOK {
		return errors.New("one or more connectivity checks failed")
	}
	return nil
}

// dashboardStreamAdapter bridges streamctrl.Controller to the dashboard
// StreamController contract. The two packages are intentionally decoupled
// (streamctrl belongs to the emitter plane, dashboard to the UI plane),
// so this tiny adapter lives in main.go where both are already imported.
type dashboardStreamAdapter struct {
	inner *streamctrl.Controller
}

func (a dashboardStreamAdapter) Start(ctx context.Context) error {
	if err := a.inner.Start(ctx); err != nil {
		return fmt.Errorf("stream adapter start: %w", err)
	}
	return nil
}

func (a dashboardStreamAdapter) Stop(ctx context.Context) error {
	if err := a.inner.Stop(ctx); err != nil {
		return fmt.Errorf("stream adapter stop: %w", err)
	}
	return nil
}

func (a dashboardStreamAdapter) Status() dashboard.StreamStatus {
	s := a.inner.Status()
	return dashboard.StreamStatus{
		LastEventAt:   s.LastEventAt,
		State:         s.State,
		LastErrorText: s.LastErrorText,
		BacklogDepth:  s.BacklogDepth,
		TotalSent:     s.TotalSent,
	}
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	// Name the collector on every outbound request instead of net/http's
	// "Go-http-client/2.0"; DefaultClient covers the call sites that use it.
	useragent.SetVersion(version)
	http.DefaultClient.Transport = useragent.Wrap(http.DefaultClient.Transport)

	loadEnvFile(".env")

	if os.Getenv("KITE_OAUTH_SUPABASE_URL") == "" {
		if u := os.Getenv("SUPABASE_URL"); u != "" {
			_ = os.Setenv("KITE_OAUTH_SUPABASE_URL", u)
		}
	}
	if os.Getenv("KITE_OAUTH_SUPABASE_ANON_KEY") == "" {
		if k := os.Getenv("SUPABASE_ANON_KEY"); k != "" {
			_ = os.Setenv("KITE_OAUTH_SUPABASE_ANON_KEY", k)
		}
	}
	if os.Getenv("KITE_OAUTH_TURNSTILE_SITE_KEY") == "" {
		if t := os.Getenv("TURNSTILE_SITE_KEY"); t != "" {
			_ = os.Setenv("KITE_OAUTH_TURNSTILE_SITE_KEY", t)
		}
	}

	if osutil.IsDoubleClicked() {
		osutil.HideConsole()
		// On Windows, the GUI wizard is the friendly default for double-click
		// launches — Windows end users don't want a terminal menu. The wizard
		// is build-tagged to Windows; on every other platform runWizard
		// returns an error and we fall back to the text-mode menu so the
		// double-click flow stays useful for dev work on macOS/Linux.
		if err := runWizard(setupArgs{}); err != nil { //nolint:staticcheck // SA4023: always true only on non-Windows builds; the Windows runWizard can return nil.
			osutil.ShowConsole()
			fmt.Printf("Wizard initialization failed: %v\n", err)
			runInteractiveMenu()
		}
		return
	}

	// Installer-style switches (/SILENT, /DIR=…) are intercepted before cobra
	// sees them: they are not POSIX flags and cobra would reject them outright,
	// which is exactly what makes SCCM/Intune/GPO deployments fall back to the
	// MSI channel today (RFC-0156 R13). parseSetupArgs only claims a command
	// line when every token is a recognized setup switch, so ordinary CLI usage
	// is untouched.
	if args, isSetup := parseSetupArgs(os.Args[1:]); isSetup {
		if err := runSetup(args); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "Error: "+err.Error())
			os.Exit(1)
		}
		return
	}

	err := newRootCmd().Execute()

	if osutil.IsAttachedToConsole() {
		printFakePrompt()
	}

	if err != nil {
		// Show the catalogued remediation inline when the failure carries a
		// KITE-E* code, so the operator sees the fix without a separate
		// `kite-collector error <code>` lookup.
		_, _ = fmt.Fprintln(os.Stderr, "Error: "+kiteerrors.Explain(err))
		os.Exit(1)
	}
}

func printFakePrompt() {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "C:\\"
	}
	if osutil.IsPowerShell() {
		fmt.Printf("\nPS %s> ", cwd)
	} else {
		fmt.Printf("\n%s> ", cwd)
	}
}

func loadEnvFile(paths ...string) {
	for _, p := range paths {
		content, err := os.ReadFile(p) //#nosec G304 -- callers pass literal paths like ".env" from main; not user-supplied
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			if (strings.HasPrefix(val, "\"") && strings.HasSuffix(val, "\"")) ||
				(strings.HasPrefix(val, "'") && strings.HasSuffix(val, "'")) {
				val = val[1 : len(val)-1]
			}
			if os.Getenv(key) == "" {
				_ = os.Setenv(key, val)
			}
		}
	}
}
