package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/partition"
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
}

// PartitionLearner wraps Rhiza's partition.Learner for one provider's CQRS
// authorization projection.
type PartitionLearner struct {
	providerID string
	learner    *partition.Learner
	lastSyncNS atomic.Int64
}

// OpenPartitionLearner creates a single-provider partition learner backed by a
// voter's /partition endpoint.
func OpenPartitionLearner(cfg PartitionLearnerConfig) (*PartitionLearner, error) {
	if cfg.ProviderID == "" {
		return nil, fmt.Errorf("provider ID is required for partition learner")
	}
	source, err := partition.RemoteSource(cfg.Endpoint, cfg.Token)
	if err != nil {
		return nil, fmt.Errorf("open remote partition source: %w", err)
	}
	return newPartitionLearner(cfg.ProviderID, source)
}

func newPartitionLearner(providerID string, source partition.Source) (*PartitionLearner, error) {
	learner, err := partition.NewLearner(providerID, AuthzProjectionTable, source)
	if err != nil {
		return nil, fmt.Errorf("create partition learner: %w", err)
	}
	if err := learner.SetIndexes(
		partition.IndexSpec{Name: "idx_pap_lookup", Columns: []string{"organization_id", "subject_type", "subject_id", "action_id"}},
		partition.IndexSpec{Name: "idx_pap_kind", Columns: []string{"entry_kind"}},
	); err != nil {
		_ = learner.Close()
		return nil, fmt.Errorf("configure partition learner indexes: %w", err)
	}
	return &PartitionLearner{providerID: providerID, learner: learner}, nil
}

// ProviderID returns the single provider partition owned by this learner.
func (p *PartitionLearner) ProviderID() string { return p.providerID }

// Sync fetches and atomically replaces this provider's in-memory projection.
func (p *PartitionLearner) Sync(ctx context.Context) error {
	if err := p.learner.Sync(ctx); err != nil {
		return err
	}
	p.lastSyncNS.Store(time.Now().UTC().UnixNano())
	return nil
}

// LastSyncAge returns the duration since the last successful projection sync.
// Returns false if no sync has succeeded yet.
func (p *PartitionLearner) LastSyncAge() (time.Duration, bool) {
	ns := p.lastSyncNS.Load()
	if ns == 0 {
		return 0, false
	}
	return time.Since(time.Unix(0, ns)), true
}

// IsFresh reports whether the learner has synced within maxStaleness.
func (p *PartitionLearner) IsFresh(maxStaleness time.Duration) bool {
	age, ok := p.LastSyncAge()
	if !ok {
		return false
	}
	if maxStaleness <= 0 {
		return true
	}
	return age <= maxStaleness
}

// RunRefresh periodically refreshes the projection until ctx is canceled.
func (p *PartitionLearner) RunRefresh(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := p.Sync(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("partition learner refresh sync failed", "provider", p.providerID, "error", err)
			}
		}
	}
}

// Status returns Rhiza's learner synchronization status.
func (p *PartitionLearner) Status() partition.LearnerStatus { return p.learner.Status() }

// Close releases the learner's in-memory SQLite projection.
func (p *PartitionLearner) Close() error { return p.learner.Close() }

// Query executes a read-only SQL query against the local in-memory projection.
// consistency must be "local" or "linearizable" (defaults to "local").
func (p *PartitionLearner) Query(ctx context.Context, consistency, query string, args ...any) (network.QueryResponse, error) {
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

// CheckProjectionPermission evaluates whether the requested exact tuple is
// allowed using a single atomic query against this learner's in-memory
// provider_authz_projection rows.
func (p *PartitionLearner) CheckProjectionPermission(ctx context.Context, req ProjectionCheckRequest) (bool, uint64, error) {
	consistency := req.Consistency
	if consistency == "" {
		consistency = "local"
	}
	res, err := p.Query(ctx, consistency,
		`SELECT allow, valid_from, valid_until FROM provider_authz_projection
		 WHERE entry_kind='role_grant'
		   AND partition_id=?
		   AND organization_id=?
		   AND subject_type=?
		   AND subject_id=?
		   AND action_id=?
		   AND resource_type=?
		   AND resource_id=?
		   AND allow=1
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE ps.entry_kind='provider_status'
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )
		 LIMIT 1`,
		p.providerID, req.OrganizationID, req.SubjectType, req.SubjectID, req.ActionID, req.ResourceType, req.ResourceID, p.providerID)
	if err != nil {
		return false, 0, err
	}
	if len(res.Rows) == 0 {
		return false, res.AppliedSlot, nil
	}
	now := time.Now().UTC()
	if res.Rows[0][1] != nil {
		vf, ok := res.Rows[0][1].(string)
		if !ok {
			return false, res.AppliedSlot, nil
		}
		if vf != "" {
			t, parseErr := time.Parse(time.RFC3339Nano, vf)
			if parseErr != nil || now.Before(t) {
				return false, res.AppliedSlot, nil
			}
		}
	}
	if res.Rows[0][2] != nil {
		vu, ok := res.Rows[0][2].(string)
		if !ok {
			return false, res.AppliedSlot, nil
		}
		if vu != "" {
			t, parseErr := time.Parse(time.RFC3339Nano, vu)
			if parseErr != nil || !now.Before(t) {
				return false, res.AppliedSlot, nil
			}
		}
	}
	return true, res.AppliedSlot, nil
}

// ProjectedHTTPCatalog represents the active HTTP capability catalog stored in
// a provider partition projection for Exposure.
type ProjectedHTTPCatalog struct {
	Generation    int64  `json:"generation"`
	CatalogDigest string `json:"catalogDigest"`
	ActivatedAt   string `json:"activatedAt"`
	CanonicalJSON string `json:"canonicalJson"`
}

// GetActiveHTTPCapabilityCatalog returns the active HTTP capability catalog
// for this learner's provider from the in-memory projection.
func (p *PartitionLearner) GetActiveHTTPCapabilityCatalog(ctx context.Context, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	if consistency == "" {
		consistency = "local"
	}
	res, err := p.Query(ctx, consistency,
		`SELECT payload_json FROM provider_authz_projection
		 WHERE entry_kind='http_capability_active'
		   AND partition_id=?
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE ps.entry_kind='provider_status'
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )
		 LIMIT 1`,
		p.providerID, p.providerID)
	if err != nil {
		return nil, 0, err
	}
	if len(res.Rows) == 0 {
		return nil, res.AppliedSlot, nil
	}
	raw, ok := res.Rows[0][0].(string)
	if !ok {
		return nil, res.AppliedSlot, fmt.Errorf("unexpected projected HTTP capability catalog payload type")
	}
	var cat ProjectedHTTPCatalog
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		return nil, res.AppliedSlot, fmt.Errorf("decode projected HTTP capability catalog: %w", err)
	}
	return &cat, res.AppliedSlot, nil
}

// GetActiveGRPCCapabilityCatalog returns the active gRPC capability catalog
// for this learner's provider from the in-memory projection when the provider
// is active.
func (p *PartitionLearner) GetActiveGRPCCapabilityCatalog(ctx context.Context, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	if consistency == "" {
		consistency = "local"
	}
	res, err := p.Query(ctx, consistency,
		`SELECT payload_json FROM provider_authz_projection
		 WHERE entry_kind='grpc_capability_active'
		   AND partition_id=?
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE ps.entry_kind='provider_status'
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )
		 LIMIT 1`,
		p.providerID, p.providerID)
	if err != nil {
		return nil, 0, err
	}
	if len(res.Rows) == 0 {
		return nil, res.AppliedSlot, nil
	}
	raw, ok := res.Rows[0][0].(string)
	if !ok {
		return nil, res.AppliedSlot, fmt.Errorf("unexpected projected gRPC capability catalog payload type")
	}
	var cat ProjectedHTTPCatalog
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		return nil, res.AppliedSlot, fmt.Errorf("decode projected gRPC capability catalog: %w", err)
	}
	return &cat, res.AppliedSlot, nil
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
	res, err := p.Query(ctx, "local",
		`SELECT allow, valid_until, payload_json FROM provider_authz_projection
		 WHERE entry_kind='pep_client'
		   AND partition_id=?
		   AND subject_id=?
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE ps.entry_kind='provider_status'
		       AND ps.partition_id=?
		       AND ps.allow=1
		   )
		 LIMIT 1`,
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

// PartitionHandler exposes one provider's CQRS authorization projection from
// an Operator-managed voter via Rhiza's pkg/partition SnapshotHandler.
func (s *Store) PartitionHandler(providerID, token string) (http.Handler, error) {
	if s == nil || s.managed == nil {
		return nil, fmt.Errorf("managed Rhiza voter runtime required for partition handler")
	}
	if token == "" {
		return nil, fmt.Errorf("partition read token is required")
	}
	source, err := partition.ManagedSource(s.managed.Host(), providerID, AuthzProjectionTable)
	if err != nil {
		return nil, fmt.Errorf("create managed partition source: %w", err)
	}
	return partition.SnapshotHandler(token, source), nil
}
