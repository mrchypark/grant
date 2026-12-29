package grant

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/partition"
	"github.com/mrchypark/rhiza/pkg/partitionclient"
)

// AuthzProjectionTable is the CQRS read-model table partitioned by provider_id
// for Rhiza partition learners.
const AuthzProjectionTable = "provider_authz_projection"

// PartitionLearnerConfig configures a read-only, single-provider partition
// learner backed by Rhiza pkg/partition. It requires no object-store
// credentials, no WAL, and no cluster membership.
type PartitionLearnerConfig struct {
	Endpoint        string
	Token           string
	ProviderID      string
	RefreshInterval time.Duration
	// LongPollWait enables Rhiza RemoteFeedSource (since=<slot>&wait=<ms>,
	// ETag/304, singleflight, delta, and instant wakeup on voter mutations).
	LongPollWait time.Duration
	// DataDir optionally stores ephemeral file-backed SQLite view databases
	// on disk instead of :memory: via Rhiza Learner.SetDataDir.
	DataDir string
	// AllowInsecureHTTP permits plain http:// endpoints on non-loopback hosts
	// (e.g. inside an isolated Kubernetes cluster network). Defaults to false.
	AllowInsecureHTTP bool
}

// GuardedPartitionLearnerConfig configures a Kubernetes-guarded single-provider
// partition learner backed by Rhiza's GuardedLearner.
type GuardedPartitionLearnerConfig struct {
	Binding           partitionclient.Binding
	Guard             partitionclient.GuardConfig
	DataDir           string
	RefreshInterval   time.Duration
	AllowInsecureHTTP bool
}

// PartitionLearner wraps Rhiza's partitionclient.Learner for one provider's CQRS
// authorization projection.
type PartitionLearner struct {
	providerID      string
	learner         *partitionclient.Learner
	lastSync        atomic.Pointer[time.Time]
	longPollWait    time.Duration
	refreshInterval time.Duration
}

func validatePartitionEndpoint(raw string, allowInsecureHTTP bool) (string, error) {
	endpoint := strings.TrimSpace(raw)
	eu, err := url.Parse(endpoint)
	if err != nil || eu.Host == "" || eu.User != nil || eu.RawQuery != "" || eu.Fragment != "" || (eu.Scheme != "http" && eu.Scheme != "https") {
		return "", fmt.Errorf("invalid partition endpoint")
	}
	if eu.Scheme == "http" {
		host := eu.Hostname()
		if host != "127.0.0.1" && host != "localhost" && host != "::1" && !allowInsecureHTTP {
			return "", fmt.Errorf("partition endpoint must use https for non-loopback hosts (set AllowInsecureHTTP=true to allow plain http)")
		}
	}
	return endpoint, nil
}

// PreparePartitionDataDir ensures dataDir exists with 0700 permissions and
// removes any stale ephemeral partition-view-*.db* files from prior runs.
// Assumes one partition learner per dedicated dataDir.
func PreparePartitionDataDir(dataDir string) error {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create partition data dir: %w", err)
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "partition-view-") || !strings.Contains(name, ".db") {
			continue
		}
		path := filepath.Join(dataDir, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale partition view %s: %w", path, err)
		}
	}
	return nil
}

// OpenPartitionLearner creates a single-provider partition learner backed by a
// voter's /partition endpoint (using RemoteFeedSource when LongPollWait > 0).
func OpenPartitionLearner(cfg PartitionLearnerConfig) (*PartitionLearner, error) {
	providerID := strings.TrimSpace(cfg.ProviderID)
	if providerID == "" {
		return nil, fmt.Errorf("provider ID is required for partition learner")
	}
	if providerID == "grant-management" {
		return nil, fmt.Errorf("partition learner does not support grant-management platform provider")
	}
	endpoint, err := validatePartitionEndpoint(cfg.Endpoint, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if len(cfg.Token) < 32 {
		return nil, fmt.Errorf("partition token must be at least 32 bytes")
	}
	if cfg.LongPollWait < 0 {
		return nil, fmt.Errorf("longPollWait must not be negative")
	}
	if cfg.RefreshInterval < 0 {
		return nil, fmt.Errorf("refreshInterval must not be negative")
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if err := PreparePartitionDataDir(dataDir); err != nil {
		return nil, err
	}
	var source partition.Source
	if cfg.LongPollWait > 0 {
		source, err = partition.RemoteFeedSource(endpoint, cfg.Token, cfg.LongPollWait)
	} else {
		source, err = partition.RemoteSource(endpoint, cfg.Token)
	}
	if err != nil {
		return nil, fmt.Errorf("open remote partition source: %w", err)
	}
	p, err := newPartitionLearner(providerID, source)
	if err != nil {
		return nil, err
	}
	if dataDir != "" {
		if err := p.learner.SetDataDir(dataDir); err != nil {
			_ = p.Close()
			return nil, fmt.Errorf("configure partition learner data dir: %w", err)
		}
	}
	p.longPollWait = cfg.LongPollWait
	p.refreshInterval = cfg.RefreshInterval
	return p, nil
}

var partitionLearnerIndexes = []partitionclient.IndexSpec{
	{Name: "idx_pap_role_action", Columns: []string{"entry_kind", "partition_id", "action_id", "application_id", "allow"}},
	{Name: "idx_pap_lookup", Columns: []string{"organization_id", "subject_type", "subject_id", "application_id"}},
	{Name: "idx_pap_kind", Columns: []string{"entry_kind"}},
	{Name: "idx_pap_scope_scan", Columns: []string{"entry_kind", "partition_id", "organization_id", "application_id", "resource_type", "subject_type", "subject_id", "resource_id"}},
	{Name: "idx_pap_resource_check", Columns: []string{"entry_kind", "partition_id", "organization_id", "application_id", "resource_type", "resource_id"}},
}

func newPartitionLearner(providerID string, source partition.Source) (*PartitionLearner, error) {
	learner, err := partitionclient.NewLearner(providerID, AuthzProjectionTable, func(ctx context.Context) (partitionclient.Snapshot, error) {
		snap, err := source(partitionContext(ctx))
		return partitionclient.Snapshot(snap), err
	})
	if err != nil {
		return nil, fmt.Errorf("create partition learner: %w", err)
	}
	if err := learner.SetIndexes(partitionLearnerIndexes...); err != nil {
		_ = learner.Close()
		return nil, fmt.Errorf("configure partition learner indexes: %w", err)
	}
	return &PartitionLearner{providerID: providerID, learner: learner}, nil
}

// ProviderID returns the single provider partition owned by this learner.
func (p *PartitionLearner) ProviderID() string {
	if p == nil {
		return ""
	}
	return p.providerID
}

// Sync fetches and atomically replaces this provider's in-memory projection.
func (p *PartitionLearner) Sync(ctx context.Context) error {
	if p == nil || p.learner == nil {
		return serviceError(503, "unavailable: partition learner is not initialized")
	}
	if err := p.learner.Sync(ctx); err != nil {
		return err
	}
	// An empty partition is valid before provisioning but cannot authorize.
	res, err := p.Query(ctx, "local", `SELECT 1 FROM provider_authz_projection
	 WHERE NOT EXISTS (SELECT 1 FROM provider_authz_projection ps WHERE `+partitionProviderSQL+` AND ps.partition_id=?) LIMIT 1`, p.providerID)
	if err != nil || len(res.Rows) != 0 {
		p.lastSync.Store(nil)
		return serviceError(503, "unavailable: invalid partition projection; run POST /ops/partition/refresh on the upgraded voter and resync")
	}
	now := time.Now()
	p.lastSync.Store(&now)
	return nil
}

// LastSyncAge returns the duration since the last successful projection sync.
// Returns false if no sync has succeeded yet.
func (p *PartitionLearner) LastSyncAge() (time.Duration, bool) {
	if p == nil {
		return 0, false
	}
	t := p.lastSync.Load()
	if t == nil {
		return 0, false
	}
	return time.Since(*t), true
}

// IsFresh reports whether the learner has synced within maxStaleness.
// Fails closed when maxStaleness <= 0 or no sync has succeeded.
func (p *PartitionLearner) IsFresh(maxStaleness time.Duration) bool {
	if p == nil || p.learner == nil || maxStaleness <= 0 {
		return false
	}
	age, ok := p.LastSyncAge()
	if !ok {
		return false
	}
	return age <= maxStaleness
}

func rowWindowValid(vfRaw, vuRaw any, now time.Time) bool {
	if vfRaw != nil {
		vf, ok := vfRaw.(string)
		if !ok {
			return false
		}
		if vf != "" {
			if !strings.HasSuffix(vf, "Z") {
				return false
			}
			if t, err := time.Parse(time.RFC3339Nano, vf); err != nil || now.Before(t) {
				return false
			}
		}
	}
	if vuRaw != nil {
		vu, ok := vuRaw.(string)
		if !ok {
			return false
		}
		if vu != "" {
			if !strings.HasSuffix(vu, "Z") {
				return false
			}
			if t, err := time.Parse(time.RFC3339Nano, vu); err != nil || now.After(t) {
				return false
			}
		}
	}
	return true
}

// RunRefresh periodically refreshes the projection until ctx is canceled.
// When using RemoteFeedSource (long-poll), each Sync blocks up to LongPollWait
// and wakes up immediately when the voter calls NotifyHint.
// Failures use bounded exponential backoff with jitter to avoid thundering herds.
func (p *PartitionLearner) RunRefresh(ctx context.Context, interval time.Duration) error {
	if p == nil || p.learner == nil {
		return serviceError(503, "unavailable: partition learner is not initialized")
	}
	if interval <= 0 {
		interval = p.refreshInterval
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}
	maxBackoff := interval * 4
	if maxBackoff < 30*time.Second {
		maxBackoff = 30 * time.Second
	}
	perSyncTimeout := 10 * time.Second
	if p.longPollWait > 0 {
		perSyncTimeout = p.longPollWait + 10*time.Second
	}
	consecutiveFailures := 0
	for {
		start := time.Now()
		sctx, cancel := context.WithTimeout(ctx, perSyncTimeout)
		err := p.Sync(sctx)
		cancel()
		delay := interval
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("partition learner refresh sync failed", "provider", p.providerID, "error", err)
			}
			consecutiveFailures++
			backoff := interval
			for i := 1; i < consecutiveFailures && backoff < maxBackoff; i++ {
				backoff *= 2
			}
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			// Apply ±25% jitter.
			jitter := time.Duration(float64(backoff) * (0.75 + 0.5*rand.Float64()))
			delay = jitter
		} else {
			consecutiveFailures = 0
			// When using RemoteFeedSource long-poll, avoid sleeping a full interval
			// after a healthy wakeup, while keeping a small floor to prevent tight loops
			// if an intermediary strips wait=.
			if p.longPollWait > 0 {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if time.Since(start) >= 50*time.Millisecond {
					continue
				}
				delay = 50 * time.Millisecond
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Status returns Rhiza's learner synchronization status.
func (p *PartitionLearner) Status() partitionclient.LearnerStatus {
	if p == nil || p.learner == nil {
		return partitionclient.LearnerStatus{}
	}
	return p.learner.Status()
}

// Close releases the learner's in-memory SQLite projection.
func (p *PartitionLearner) Close() error {
	if p == nil || p.learner == nil {
		return nil
	}
	return p.learner.Close()
}

// Query executes a read-only SQL query against the local in-memory projection.
// consistency must be "local" or "linearizable" (defaults to "local").
func (p *PartitionLearner) Query(ctx context.Context, consistency, query string, args ...any) (network.QueryResponse, error) {
	if p == nil || p.learner == nil {
		return network.QueryResponse{}, serviceError(503, "unavailable: partition learner is not initialized")
	}
	if consistency == "" {
		consistency = "local"
	}
	return p.learner.Query(ctx, network.QueryRequest{
		SQL:         query,
		Args:        args,
		Consistency: consistency,
	})
}

// ProjectionCheckRequest describes a permission check evaluated against the
// learner's single-provider CQRS projection.
type ProjectionCheckRequest struct {
	OrganizationID string `json:"organizationId"`
	SubjectType    string `json:"subjectType"`
	SubjectID      string `json:"subjectId"`
	ActionID       string `json:"actionId"`
	ResourceType   string `json:"resourceType"`
	ResourceID     string `json:"resourceId"`
	Consistency    string `json:"consistency,omitempty"`
}

// CheckProjectionPermission evaluates whether the requested tuple is allowed
// using a single atomic query against this learner's provider_authz_projection,
// enforcing provider_status, org_status, and (for user subjects) org_membership
// and group_membership grants consistently with PartitionPDP.
func (p *PartitionLearner) CheckProjectionPermission(ctx context.Context, req ProjectionCheckRequest) (bool, uint64, error) {
	if p == nil || p.learner == nil {
		return false, 0, serviceError(503, "unavailable: partition learner is not initialized")
	}
	if req.OrganizationID == "" || req.SubjectID == "" || req.ActionID == "" || req.ResourceType == "" || req.ResourceID == "" {
		return false, 0, serviceError(400, "missing required projection check fields")
	}
	consistency := req.Consistency
	if consistency == "" {
		consistency = "local"
	} else if consistency != "local" && consistency != "linearizable" {
		return false, 0, serviceError(400, "invalid consistency")
	}
	if req.SubjectType == "" {
		req.SubjectType = "user"
	}
	res, err := p.Query(ctx, consistency,
		`SELECT rb.valid_from, rb.valid_until FROM provider_authz_projection rb
		 WHERE rb.entry_kind='role_binding'
		   AND rb.partition_id=?
		   AND rb.organization_id=?
		   AND `+partitionRoleActionSQL+`
		   AND rb.resource_type=?
		   AND rb.resource_id=?
		   AND rb.allow=1
		   AND (
		     (rb.subject_type=? AND rb.subject_id=?) OR
		     (?='user' AND rb.subject_type='organization' AND rb.subject_id=?) OR
		     (?='user' AND rb.subject_type='group' AND EXISTS (
		       SELECT 1 FROM provider_authz_projection gm
		       WHERE gm.entry_kind='group_membership'
		         AND gm.partition_id=?
		         AND gm.organization_id=?
		         AND gm.subject_type=rb.subject_id
		         AND gm.subject_id=?
		         AND gm.allow=1
		     ))
		   )
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE `+partitionProviderSQL+`
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection o
		     WHERE o.entry_kind='org_status'
		       AND o.partition_id=?
		       AND o.organization_id=?
		       AND o.allow=1
		   )
		   AND (
		     ?<>'user' OR EXISTS (
		       SELECT 1 FROM provider_authz_projection om
		       WHERE om.entry_kind='org_membership'
		         AND om.partition_id=?
		         AND om.organization_id=?
		         AND om.subject_id=?
		         AND om.allow=1
		     )
		   )`,
		p.providerID, req.OrganizationID, req.ActionID, req.ResourceType, req.ResourceID,
		req.SubjectType, req.SubjectID,
		req.SubjectType, req.OrganizationID,
		req.SubjectType, p.providerID, req.OrganizationID, req.SubjectID,
		p.providerID,
		p.providerID, req.OrganizationID,
		req.SubjectType, p.providerID, req.OrganizationID, req.SubjectID)
	if err != nil {
		return false, 0, err
	}
	if len(res.Rows) == 0 {
		return false, res.AppliedSlot, nil
	}
	now := time.Now().UTC()
	for _, row := range res.Rows {
		if rowWindowValid(row[0], row[1], now) {
			return true, res.AppliedSlot, nil
		}
	}
	return false, res.AppliedSlot, nil
}

// ProjectedHTTPCatalog represents the active HTTP capability catalog stored in
// a provider partition projection for Exposure.
type ProjectedHTTPCatalog struct {
	Generation    int64  `json:"generation"`
	CatalogDigest string `json:"catalogDigest"`
	ActivatedAt   string `json:"activatedAt"`
	CanonicalJSON string `json:"canonicalJson"`
}

func (p *PartitionLearner) getActiveCatalog(ctx context.Context, entryKind, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	if p == nil || p.learner == nil {
		return nil, 0, serviceError(503, "unavailable: partition learner is not initialized")
	}
	if consistency == "" {
		consistency = "local"
	}
	res, err := p.Query(ctx, consistency,
		`SELECT payload_json FROM provider_authz_projection
		 WHERE entry_kind=? AND partition_id=?
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
		   )
		 LIMIT 1`,
		entryKind, p.providerID, p.providerID)
	if err != nil {
		return nil, 0, err
	}
	if len(res.Rows) == 0 {
		return nil, res.AppliedSlot, nil
	}
	raw, ok := res.Rows[0][0].(string)
	if !ok {
		return nil, res.AppliedSlot, fmt.Errorf("unexpected projected %s payload type", entryKind)
	}
	var cat ProjectedHTTPCatalog
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		return nil, res.AppliedSlot, fmt.Errorf("decode projected %s: %w", entryKind, err)
	}
	return &cat, res.AppliedSlot, nil
}

// GetActiveHTTPCapabilityCatalog returns the active HTTP capability catalog.
func (p *PartitionLearner) GetActiveHTTPCapabilityCatalog(ctx context.Context, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	return p.getActiveCatalog(ctx, "http_capability_active", consistency)
}

// GetActiveGRPCCapabilityCatalog returns the active gRPC capability catalog.
func (p *PartitionLearner) GetActiveGRPCCapabilityCatalog(ctx context.Context, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	return p.getActiveCatalog(ctx, "grpc_capability_active", consistency)
}

// ProjectedPEPClient represents a provider PEP enforcer client row stored in
// the partition projection.
type ProjectedPEPClient struct {
	PepClientID       string  `json:"pepClientId"`
	AuthorizationMode string  `json:"authorizationMode"`
	Lifecycle         string  `json:"lifecycle"`
	PolicyRevision    int64   `json:"policyRevision"`
	ValidUntil        *string `json:"validUntil,omitempty"`
	Active            bool    `json:"active"`
}

// GetPEPClient returns a PEP client's projected status for this provider,
// marking expired valid_until entries inactive.
func (p *PartitionLearner) GetPEPClient(ctx context.Context, pepClientID string) (*ProjectedPEPClient, uint64, error) {
	if p == nil || p.learner == nil {
		return nil, 0, serviceError(503, "unavailable: partition learner is not initialized")
	}
	res, err := p.Query(ctx, "local",
		`SELECT allow, valid_until, payload_json FROM provider_authz_projection
		 WHERE entry_kind='pep_client'
		   AND partition_id=?
		   AND subject_id=?
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE `+partitionProviderSQL+`
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )`,
		p.providerID, pepClientID, p.providerID)
	if err != nil {
		return nil, 0, err
	}
	if len(res.Rows) == 0 {
		return nil, res.AppliedSlot, nil
	}
	raw, ok := res.Rows[0][2].(string)
	if !ok {
		return nil, res.AppliedSlot, fmt.Errorf("unexpected projected PEP client payload type")
	}
	var client ProjectedPEPClient
	if err := json.Unmarshal([]byte(raw), &client); err != nil {
		return nil, res.AppliedSlot, fmt.Errorf("decode projected PEP client: %w", err)
	}
	client.Active = res.Rows[0][0] == int64(1)
	if res.Rows[0][1] != nil {
		vu, ok := res.Rows[0][1].(string)
		if !ok {
			client.Active = false
		} else if vu != "" {
			client.ValidUntil = &vu
			t, parseErr := time.Parse(time.RFC3339Nano, vu)
			if parseErr != nil || !time.Now().UTC().Before(t) {
				client.Active = false
			}
		}
	}
	return &client, res.AppliedSlot, nil
}

func (s *Store) notifyFeedHint(providerID string, slot uint64) {
	if s == nil || providerID == "" || slot == 0 {
		return
	}
	s.feedMu.Lock()
	fs := s.feedStore
	scope, ok := s.feedScopes[providerID]
	s.feedMu.Unlock()
	if fs != nil && ok {
		fs.NotifyHint(scope, slot)
	}
}

// startPartitionFeedWatcherLocked subscribes to Rhiza WatchTables on
// provider_authz_projection so follower voters and checkpoint restores wake up
// attached partition-learner long-polls immediately with zero consensus cost.
func (s *Store) startPartitionFeedWatcherLocked(fs *partition.FeedStore) {
	if s.feedWatchDone != nil || fs == nil {
		return
	}
	var (
		ch     <-chan uint64
		cancel func()
		err    error
	)
	switch {
	case s.managed != nil:
		ch, cancel, err = s.managed.Host().WatchTables(AuthzProjectionTable)
	case s.db != nil:
		ch, cancel, err = s.db.WatchTables(AuthzProjectionTable)
	default:
		return
	}
	if err != nil {
		slog.Warn("partition feed WatchTables subscription failed", "table", AuthzProjectionTable, "error", err)
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	s.feedWatchStop = stop
	s.feedWatchCancel = cancel
	s.feedWatchDone = done
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case slot, ok := <-ch:
				if !ok {
					return
				}
				s.feedMu.Lock()
				scopes := make([]partition.Scope, 0, len(s.feedScopes))
				for _, sc := range s.feedScopes {
					scopes = append(scopes, sc)
				}
				s.feedMu.Unlock()
				for _, sc := range scopes {
					fs.NotifyHint(sc, slot)
				}
			}
		}
	}()
}

func (s *Store) stopPartitionFeedWatcher() {
	if s == nil {
		return
	}
	s.feedMu.Lock()
	stop := s.feedWatchStop
	cancel := s.feedWatchCancel
	done := s.feedWatchDone
	s.feedWatchStop = nil
	s.feedWatchCancel = nil
	s.feedWatchDone = nil
	s.feedMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// PartitionHandler exposes one provider's CQRS authorization projection from
// a local Rhiza voter using Rhiza's pkg/partition FeedHandler.
func (s *Store) PartitionHandler(providerID, token string) (http.Handler, error) {
	if providerID == "" {
		return nil, fmt.Errorf("provider ID is required for partition handler")
	}
	return s.MultiPartitionHandler(map[string]string{providerID: token})
}

func (s *Store) buildPartitionSource(providerID string) (partition.Scope, partition.Source, error) {
	var (
		source   partition.Source
		sourceID string
		err      error
	)
	if s.managed != nil {
		sourceID, err = s.managed.Host().PartitionSourceID()
		if err != nil {
			return partition.Scope{}, nil, fmt.Errorf("read managed partition source ID: %w", err)
		}
		source, err = managedPartitionSource(s.managed.Host(), providerID, AuthzProjectionTable)
		if err != nil {
			return partition.Scope{}, nil, fmt.Errorf("create managed partition source: %w", err)
		}
	} else if s.db != nil {
		clusterID := s.cfg.Database.ClusterID
		nodeID := s.cfg.Database.NodeID
		switch {
		case clusterID != "" && nodeID != "":
			sourceID = clusterID + "/" + nodeID
		case clusterID != "":
			sourceID = clusterID
		case nodeID != "":
			sourceID = nodeID
		default:
			sourceID = "grant-embedded-voter"
		}
		source = func(ctx context.Context) (partition.Snapshot, error) {
			return s.directPartitionSnapshot(ctx, sourceID, providerID)
		}
	} else {
		return partition.Scope{}, nil, fmt.Errorf("local Rhiza voter runtime required for partition handler")
	}
	return partition.Scope{
		SourceID:  sourceID,
		Table:     AuthzProjectionTable,
		Partition: providerID,
	}, source, nil
}

// MultiPartitionHandler exposes multiple providers' CQRS authorization
// projections over a single /partition FeedHandler endpoint, strictly isolating
// each provider with its own distinct bearer token (>= 32 bytes).
func (s *Store) MultiPartitionHandler(providers map[string]string) (http.Handler, error) {
	reg, err := s.NewPartitionTokenRegistry(providers)
	if err != nil {
		return nil, err
	}
	return reg.Handler(), nil
}

type partitionEntry struct {
	providerID   string
	token        string
	expectedAuth []byte
	scope        partition.Scope
	source       partition.Source
}

// PartitionTokenRegistry holds a live, atomically swappable map of provider
// partition bearer tokens backed by a single Rhiza FeedStore/FeedHandler.
type PartitionTokenRegistry struct {
	store    *Store
	fs       *partition.FeedStore
	updateMu sync.Mutex
	entries  atomic.Pointer[[]partitionEntry]
}

// OpenGuardedPartitionLearner creates a single-provider partition learner
// pinned to a Kubernetes Service and RhizaCluster via Rhiza's GuardedLearner.
func OpenGuardedPartitionLearner(cfg GuardedPartitionLearnerConfig) (*PartitionLearner, error) {
	providerID := strings.TrimSpace(cfg.Binding.Partition)
	if providerID == "" {
		return nil, fmt.Errorf("binding partition (provider ID) is required for guarded partition learner")
	}
	if providerID == "grant-management" {
		return nil, fmt.Errorf("partition learner does not support grant-management platform provider")
	}
	cfg.Binding.Partition = providerID
	if cfg.Binding.Table == "" {
		cfg.Binding.Table = AuthzProjectionTable
	} else if cfg.Binding.Table != AuthzProjectionTable {
		return nil, fmt.Errorf("guarded partition binding table %q does not match %q", cfg.Binding.Table, AuthzProjectionTable)
	}
	ep, err := validatePartitionEndpoint(cfg.Guard.Endpoint, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	cfg.Guard.Endpoint = ep
	if len(cfg.Guard.Token) < 32 {
		return nil, fmt.Errorf("guarded partition token must be at least 32 bytes")
	}
	if cfg.RefreshInterval < 0 {
		return nil, fmt.Errorf("refreshInterval must not be negative")
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if err := PreparePartitionDataDir(dataDir); err != nil {
		return nil, err
	}
	learner, err := partitionclient.NewGuardedLearnerFromBinding(cfg.Binding, cfg.Guard)
	if err != nil {
		return nil, fmt.Errorf("open guarded partition learner: %w", err)
	}
	if err := learner.SetIndexes(partitionLearnerIndexes...); err != nil {
		_ = learner.Close()
		return nil, fmt.Errorf("configure guarded partition learner indexes: %w", err)
	}
	p := &PartitionLearner{
		providerID:      providerID,
		learner:         learner,
		refreshInterval: cfg.RefreshInterval,
	}
	if dataDir != "" {
		if err := p.learner.SetDataDir(dataDir); err != nil {
			_ = p.Close()
			return nil, fmt.Errorf("configure guarded partition learner data dir: %w", err)
		}
	}
	return p, nil
}

// ConfigurePartitionFeedCache enables Rhiza's DiskCache on this voter's
// partition FeedStore to bound in-memory snapshot caching. Must be called
// before NewPartitionTokenRegistry.
func (s *Store) ConfigurePartitionFeedCache(dir string, maxBytes int64) error {
	if s == nil {
		return fmt.Errorf("local Rhiza voter runtime required for partition feed cache")
	}
	if dir == "" {
		return nil
	}
	s.feedMu.Lock()
	alreadyInit := s.feedStore != nil
	s.feedMu.Unlock()
	if alreadyInit {
		return fmt.Errorf("partition feed cache must be configured before initializing partition token registry")
	}
	if maxBytes <= 0 {
		maxBytes = 128 << 20 // 128 MiB default cap
	}
	cache, err := partition.NewDiskCache(dir, maxBytes)
	if err != nil {
		return fmt.Errorf("configure partition disk cache: %w", err)
	}
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	if s.feedStore != nil {
		return fmt.Errorf("partition feed cache must be configured before initializing partition token registry")
	}
	s.feedCache = cache
	return nil
}

func (s *Store) buildPartitionEntries(providers map[string]string) ([]partitionEntry, error) {
	if len(providers) == 0 {
		return nil, fmt.Errorf("at least one provider is required for partition handler")
	}
	seenTokens := make(map[string]string, len(providers))
	next := make([]partitionEntry, 0, len(providers))
	for providerID, token := range providers {
		if providerID == "" {
			return nil, fmt.Errorf("provider ID is required for partition handler")
		}
		if providerID == "grant-management" {
			return nil, fmt.Errorf("partition handler does not support grant-management platform provider")
		}
		if len(token) < 32 {
			return nil, fmt.Errorf("partition read token for provider %q must be at least 32 bytes", providerID)
		}
		if prev, dup := seenTokens[token]; dup {
			return nil, fmt.Errorf("partition read tokens must be distinct (%q and %q share a token)", prev, providerID)
		}
		seenTokens[token] = providerID
		scope, source, err := s.buildPartitionSource(providerID)
		if err != nil {
			return nil, err
		}
		next = append(next, partitionEntry{
			providerID:   providerID,
			token:        token,
			expectedAuth: []byte("Bearer " + token),
			scope:        scope,
			source:       source,
		})
	}
	return next, nil
}

// NewPartitionTokenRegistry creates a PartitionTokenRegistry initialized with
// initial provider tokens.
func (s *Store) NewPartitionTokenRegistry(initial map[string]string) (*PartitionTokenRegistry, error) {
	if s == nil {
		return nil, fmt.Errorf("local Rhiza voter runtime required for partition handler")
	}
	// Validate initial entries before initializing FeedStore or starting WatchTables
	// so failed calls never mutate store state or block ConfigurePartitionFeedCache.
	next, err := s.buildPartitionEntries(initial)
	if err != nil {
		return nil, err
	}
	s.feedMu.Lock()
	if s.feedStore == nil {
		s.feedStore = partition.NewFeedStore(partition.FeedConfig{Cache: s.feedCache, PKCols: []int{0, 1}})
	}
	if s.feedScopes == nil {
		s.feedScopes = make(map[string]partition.Scope)
	}
	for _, e := range next {
		s.feedScopes[e.providerID] = e.scope
	}
	fs := s.feedStore
	s.startPartitionFeedWatcherLocked(fs)
	s.feedMu.Unlock()

	reg := &PartitionTokenRegistry{store: s, fs: fs}
	reg.entries.Store(&next)
	return reg, nil
}

// Update atomically replaces the active provider token mapping, returning the
// IDs of any newly added providers. Existing entries remain active if Update
// returns an error.
func (r *PartitionTokenRegistry) Update(providers map[string]string) ([]string, error) {
	if r == nil || r.store == nil {
		return nil, fmt.Errorf("partition token registry is not initialized")
	}
	next, err := r.store.buildPartitionEntries(providers)
	if err != nil {
		return nil, err
	}

	r.updateMu.Lock()
	defer r.updateMu.Unlock()

	prevPtr := r.entries.Load()
	prevSet := make(map[string]struct{})
	if prevPtr != nil {
		for _, e := range *prevPtr {
			prevSet[e.providerID] = struct{}{}
		}
	}
	var added []string
	nextSet := make(map[string]struct{}, len(next))
	for _, e := range next {
		nextSet[e.providerID] = struct{}{}
		if _, ok := prevSet[e.providerID]; !ok {
			added = append(added, e.providerID)
		}
	}

	r.store.feedMu.Lock()
	for _, e := range next {
		r.store.feedScopes[e.providerID] = e.scope
	}
	for id := range prevSet {
		if _, stillPresent := nextSet[id]; !stillPresent {
			delete(r.store.feedScopes, id)
		}
	}
	r.store.feedMu.Unlock()

	r.entries.Store(&next)
	return added, nil
}

// Providers returns the currently registered provider IDs.
func (r *PartitionTokenRegistry) Providers() []string {
	if r == nil {
		return nil
	}
	ptr := r.entries.Load()
	if ptr == nil {
		return nil
	}
	ids := make([]string, 0, len(*ptr))
	for _, e := range *ptr {
		ids = append(ids, e.providerID)
	}
	return ids
}

// Has reports whether providerID is currently registered.
func (r *PartitionTokenRegistry) Has(providerID string) bool {
	if r == nil {
		return false
	}
	ptr := r.entries.Load()
	if ptr == nil {
		return false
	}
	for _, e := range *ptr {
		if e.providerID == providerID {
			return true
		}
	}
	return false
}

// Handler returns the HTTP FeedHandler backed by this live registry.
func (r *PartitionTokenRegistry) Handler() http.Handler {
	if r == nil || r.fs == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "partition token registry is not initialized", http.StatusServiceUnavailable)
		})
	}
	resolver := func(req *http.Request) (partition.ResolvedSource, error) {
		authVals := req.Header.Values("Authorization")
		if len(authVals) != 1 {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		ptr := r.entries.Load()
		if ptr == nil {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		entries := *ptr
		got := []byte(authVals[0])
		matchedIdx := -1
		for i := range entries {
			if subtle.ConstantTimeCompare(got, entries[i].expectedAuth) == 1 {
				matchedIdx = i
			}
		}
		if matchedIdx < 0 {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		m := entries[matchedIdx]
		if reqPart := req.URL.Query().Get("partition"); reqPart != "" && reqPart != m.providerID {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusForbidden}
		}
		return partition.ResolvedSource{
			Scope:  m.scope,
			Source: m.source,
			Key:    m.token,
		}, nil
	}
	handler := partition.FeedHandler(resolver, r.fs)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handler.ServeHTTP(w, req.WithContext(partitionContext(req.Context())))
	})
}

// application_id stores the role key for both normalized edge kinds.
// A semi-join preserves one result per binding and its agreement window.
const partitionRoleActionSQL = `EXISTS (
 SELECT 1 FROM provider_authz_projection ra
 WHERE ra.partition_id=rb.partition_id AND ra.entry_kind='role_action'
 AND ra.action_id=? AND ra.application_id=rb.application_id AND ra.allow=1
)`

// Check the format within each authorization statement too: a linearizable
// read can replace the local view without going through Sync.
const partitionProviderSQL = `ps.entry_kind='provider_status' AND ps.subject_type='normalized_v2'
 AND NOT EXISTS (SELECT 1 FROM provider_authz_projection WHERE entry_kind='role_grant')`

const (
	// 14 columns per projection row; stay below the SDK million-cell cap.
	partitionMaxRows  = 70_000
	partitionMaxBytes = 64 << 20
)

func partitionContext(ctx context.Context) context.Context {
	return partition.WithLimits(ctx, partition.Limits{MaxRows: partitionMaxRows, MaxBytes: partitionMaxBytes, PageRows: 4096, PageBytes: 16 << 20})
}
