package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var errProjectionSlotChanged = errors.New("partition projection slot changed during evaluation")

type slotPin struct {
	source   string
	revision string
	set      bool
	slot     uint64
}

func (s *slotPin) check(got uint64) error {
	if s == nil {
		return nil
	}
	if !s.set {
		s.set = true
		s.slot = got
		return nil
	}
	if got != s.slot {
		return errProjectionSlotChanged
	}
	return nil
}

// Never wait for the feed. If a background install races evaluation,
// discard the whole result and retry only against an already local view.
func runWithSlotPin[T any](ctx context.Context, learner *PartitionLearner, maxAge time.Duration, fn func(*slotPin) (T, error)) (T, error) {
	var zero T
	var waited bool
	for range 3 {
		if ctx.Err() != nil {
			return zero, serviceError(503, "unavailable: partition evaluation interrupted")
		}
		view := learner.readView(ctx, maxAge, &waited)
		if view != nil && view.revision == "" {
			learner.publicationStats.noRevision.Add(1)
		}
		if view == nil || view.revision == "" {
			return zero, serviceError(503, "unavailable: partition projection is stale")
		}
		pin := slotPin{set: true, slot: view.slot, source: view.source, revision: view.revision}
		value, err := fn(&pin)
		if ctx.Err() != nil {
			return zero, serviceError(503, "unavailable: partition evaluation interrupted")
		}
		if errors.Is(err, errProjectionSlotChanged) || !view.matches(learner.currentView(maxAge)) {
			continue
		}
		if err != nil {
			return zero, err
		}
		return value, nil
	}
	return zero, serviceError(503, "unavailable: partition projection changed during evaluation")
}

// PartitionPDPConfig configures a user-mode PolicyDecisionPoint
// backed by a PartitionLearner and a standalone JWKSVerifier.
type PartitionPDPConfig struct {
	PEPClientID  string
	MaxStaleness time.Duration
}

// ScopeSnapshot holds an immutable, slot-pinned set of authorized resource IDs
// for a (slot, org, user, action, resourceType, containerScope) tuple.
// Concurrent callers may safely invoke Contains, Len, and SortedIDs without locks.
type ScopeSnapshot struct {
	slot               uint64
	nextWindowBoundary time.Time
	containerAllowed   bool
	sortedIDs          []string
	idSet              map[string]struct{}
}

// Slot returns the partition projection slot at which this snapshot was computed.
func (s *ScopeSnapshot) Slot() uint64 {
	if s == nil {
		return 0
	}
	return s.slot
}

// NextWindowBoundary returns the earliest future valid_from/valid_until boundary
// strictly after the evaluation time (zero if unbounded).
func (s *ScopeSnapshot) NextWindowBoundary() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.nextWindowBoundary
}

// ContainerAllowed reports whether the capability's containerScope grant allows
// collection-wide access without enumerating individual IDs.
func (s *ScopeSnapshot) ContainerAllowed() bool {
	return s != nil && s.containerAllowed
}

// Len returns the number of individually authorized resource IDs.
func (s *ScopeSnapshot) Len() int {
	if s == nil {
		return 0
	}
	return len(s.sortedIDs)
}

// Contains reports whether resourceID is in the authorized set (O(1), 0-copy).
func (s *ScopeSnapshot) Contains(resourceID string) bool {
	if s == nil {
		return false
	}
	if s.containerAllowed {
		return true
	}
	_, ok := s.idSet[resourceID]
	return ok
}

// SortedIDs returns a defensive copy of the lexicographically sorted authorized IDs.
func (s *ScopeSnapshot) SortedIDs() []string {
	if s == nil || len(s.sortedIDs) == 0 {
		return []string{}
	}
	out := make([]string, len(s.sortedIDs))
	copy(out, s.sortedIDs)
	return out
}

type scopeCacheKey struct {
	source       string
	revision     string
	slot         uint64
	orgID        string
	userID       string
	actionID     string
	resourceType string
	containerKey string
}

const maxScopeCacheEntries = 1024

// PartitionPDP evaluates HTTP/gRPC capability catalogs, decisions, and
// user-mode batch checks only against the last validated local SQLite view.
// Changes become visible at Sync; expiration fails closed even on cache hits.
type PartitionPDP struct {
	learner     *PartitionLearner
	verifier    *JWKSVerifier
	cfg         PartitionPDPConfig
	scopeMu     sync.RWMutex
	scopeSource string
	scopeSlot   uint64
	scopeCache  map[scopeCacheKey]*ScopeSnapshot
}

// NewPartitionPDP constructs a PartitionPDP.
func NewPartitionPDP(learner *PartitionLearner, verifier *JWKSVerifier, cfg PartitionPDPConfig) (*PartitionPDP, error) {
	if learner == nil || learner.currentLearner() == nil {
		return nil, fmt.Errorf("partition learner is required")
	}
	if learner.ProviderID() == "grant-management" {
		return nil, fmt.Errorf("partition PDP does not support grant-management platform provider")
	}
	if verifier == nil || verifier.client == nil {
		return nil, fmt.Errorf("JWKS verifier is required")
	}
	cfg.PEPClientID = strings.TrimSpace(cfg.PEPClientID)
	if cfg.PEPClientID == "" {
		return nil, fmt.Errorf("PEP client ID is required for partition PDP")
	}
	if cfg.MaxStaleness < 0 {
		return nil, fmt.Errorf("MaxStaleness must not be negative")
	}
	if cfg.MaxStaleness == 0 {
		cfg.MaxStaleness = 30 * time.Second
	}
	if learner.refreshInterval > 0 && learner.refreshInterval >= cfg.MaxStaleness {
		return nil, fmt.Errorf("partition learner refreshInterval (%s) must be less than MaxStaleness (%s)", learner.refreshInterval, cfg.MaxStaleness)
	}
	if learner.longPollWait > 0 && learner.longPollWait >= cfg.MaxStaleness {
		return nil, fmt.Errorf("partition learner longPollWait (%s) must be less than MaxStaleness (%s)", learner.longPollWait, cfg.MaxStaleness)
	}
	if learner.longPollWait > 0 && learner.refreshInterval > 0 && learner.refreshInterval+learner.longPollWait >= cfg.MaxStaleness {
		return nil, fmt.Errorf("partition learner refreshInterval + longPollWait (%s) must be less than MaxStaleness (%s)", learner.refreshInterval+learner.longPollWait, cfg.MaxStaleness)
	}
	return &PartitionPDP{learner: learner, verifier: verifier, cfg: cfg}, nil
}

// CheckPermission evaluates a direct subject/action/resource permission check
// against the learner's projection while enforcing MaxStaleness fail-closed.
func (p *PartitionPDP) CheckPermission(ctx context.Context, req ProjectionCheckRequest) (bool, uint64, error) {
	if p == nil || p.learner == nil {
		return false, 0, serviceError(503, "unavailable: partition PDP is not initialized")
	}
	return p.learner.checkProjectionPermission(ctx, req, p.cfg.MaxStaleness)
}

func (p *PartitionPDP) checkFreshAndProvider(ctx context.Context, provider string) error {
	if p == nil || p.learner == nil || p.verifier == nil {
		return serviceError(503, "unavailable: partition PDP is not initialized")
	}
	if provider != p.learner.ProviderID() {
		return serviceError(403, "forbidden: provider partition mismatch")
	}
	if !p.learner.IsFreshContext(ctx, p.cfg.MaxStaleness) {
		return serviceError(503, "unavailable: partition projection is stale")
	}
	return nil
}

func activeUserPEP(ctx context.Context, learner *PartitionLearner, pepClientID string) (ProjectedPEPClient, error) {
	return runWithSlotPin(ctx, learner, 0, func(pin *slotPin) (ProjectedPEPClient, error) {
		return activeUserPEPPinned(ctx, learner, pepClientID, pin)
	})
}

func activeUserPEPPinned(ctx context.Context, learner *PartitionLearner, pepClientID string, pin *slotPin) (ProjectedPEPClient, error) {
	pepID := strings.TrimSpace(pepClientID)
	if pepID == "" {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: PEP client ID is not configured")
	}
	pep, slot, err := learner.getPEPClient(ctx, pepID)
	if err != nil {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: PEP client lookup failed")
	}
	if err := pin.check(slot); err != nil {
		return ProjectedPEPClient{}, err
	}
	if pep == nil || !pep.Active {
		return ProjectedPEPClient{}, serviceError(403, "forbidden: PEP client is not active")
	}
	if pep.AuthorizationMode != "user" {
		return ProjectedPEPClient{}, serviceError(412, "precondition failed: partition learner only supports user authorization mode")
	}
	if pep.PolicyRevision <= 0 {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: invalid PEP policy revision")
	}
	return *pep, nil
}

func (p *PartitionPDP) activeUserPEP(ctx context.Context) (ProjectedPEPClient, error) {
	return activeUserPEP(ctx, p.learner, p.cfg.PEPClientID)
}

func (p *PartitionPDP) resolveLocalUser(ctx context.Context, identity ExternalIdentity, org string, pin *slotPin) (string, error) {
	org = strings.TrimSpace(org)
	if org == "" {
		return "", serviceError(400, "organizationId is required")
	}
	res, err := p.learner.Query(ctx, "local",
		`SELECT allow, payload_json FROM provider_authz_projection
		 WHERE entry_kind='user_identity' AND partition_id=? AND subject_id=? LIMIT 1`,
		p.learner.ProviderID(), identity.ExternalUserID)
	if err != nil {
		return "", serviceError(503, "unavailable: identity projection lookup failed")
	}
	if err := pin.check(res.AppliedSlot); err != nil {
		return "", err
	}
	if len(res.Rows) == 0 {
		return "", serviceError(403, "forbidden: local user identity not found")
	}
	if res.Rows[0][0] != int64(1) {
		return "", serviceError(403, "forbidden: local user is inactive")
	}
	raw, ok := res.Rows[0][1].(string)
	if !ok {
		return "", serviceError(503, "unavailable: invalid identity projection payload")
	}
	var payload struct {
		UserID string `json:"userId"`
		Active bool   `json:"active"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil || payload.UserID == "" {
		return "", serviceError(503, "unavailable: invalid identity projection payload")
	}
	if !payload.Active {
		return "", serviceError(403, "forbidden: local user is inactive")
	}
	memRes, err := p.learner.Query(ctx, "local",
		`SELECT allow FROM provider_authz_projection
		 WHERE entry_kind='org_membership' AND partition_id=? AND organization_id=? AND subject_id=? AND allow=1
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection o
		     WHERE o.entry_kind='org_status' AND o.partition_id=? AND o.organization_id=? AND o.allow=1
		   )
		 LIMIT 1`,
		p.learner.ProviderID(), org, payload.UserID, p.learner.ProviderID(), org)
	if err != nil {
		return "", serviceError(503, "unavailable: membership projection lookup failed")
	}
	if err := pin.check(memRes.AppliedSlot); err != nil {
		return "", err
	}
	if len(memRes.Rows) == 0 {
		return "", serviceError(403, "forbidden: local user is not an active member of an active organization")
	}
	return payload.UserID, nil
}

func (p *PartitionPDP) isActionAllowed(ctx context.Context, userID, org, actionID, resourceType, resourceID string, pin *slotPin) (bool, error) {
	now := time.Now().UTC()
	res, err := p.learner.Query(ctx, "local",
		`SELECT valid_from, valid_until FROM provider_authz_projection rb
		 WHERE rb.entry_kind='role_binding'
		   AND rb.partition_id=?
		   AND rb.organization_id=?
		   AND `+partitionRoleActionSQL+`
		   AND rb.resource_type=?
		   AND rb.resource_id=?
		   AND rb.allow=1
		   AND (
		     (rb.subject_type='user' AND rb.subject_id=?) OR
		     (rb.subject_type='organization' AND rb.subject_id=?) OR
		     (rb.subject_type='group' AND EXISTS (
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
		     WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
		   )`,
		p.learner.ProviderID(), org, actionID, resourceType, resourceID,
		userID, org, p.learner.ProviderID(), org, userID, p.learner.ProviderID())
	if err != nil {
		return false, serviceError(503, "unavailable: authorization projection query failed")
	}
	if err := pin.check(res.AppliedSlot); err != nil {
		return false, err
	}
	for _, row := range res.Rows {
		if rowWindowValid(row[0], row[1], now) {
			return true, nil
		}
	}
	return false, nil
}

func pepLease(provider string, pep ProjectedPEPClient, ttl time.Duration) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	var validUntil *string
	if pep.ValidUntil != nil && *pep.ValidUntil != "" {
		validUntil = pep.ValidUntil
	}
	exp, err := grpcPEPLeaseExpiry(ProviderPepClient{
		ProviderID: provider, PepClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, Lifecycle: pep.Lifecycle,
		PolicyRevision: pep.PolicyRevision, ValidUntil: validUntil,
	}, now, ttl)
	return now, exp, err
}

func decodeProjectedCatalog[T any](ctx context.Context, learner *PartitionLearner, entryKind, provider string, pep ProjectedPEPClient, pin *slotPin) (*ProjectedHTTPCatalog, []T, []HttpResponseResource, time.Time, time.Time, error) {
	cat, slot, err := learner.getActiveCatalog(ctx, entryKind, "local")
	if err != nil {
		return nil, nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: capability catalog read failed")
	}
	if err := pin.check(slot); err != nil {
		return nil, nil, nil, time.Time{}, time.Time{}, err
	}
	if cat == nil {
		return nil, nil, nil, time.Time{}, time.Time{}, serviceError(404, "active capability catalog not found")
	}
	if cat.Generation <= 0 || cat.CatalogDigest == "" {
		return nil, nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: invalid projected capability catalog metadata")
	}
	var caps []T
	var respResources []HttpResponseResource
	if err := json.Unmarshal([]byte(cat.CanonicalJSON), &caps); err != nil {
		var wrapped struct {
			Capabilities      *[]T                   `json:"capabilities"`
			ResponseResources []HttpResponseResource `json:"responseResources,omitempty"`
		}
		if err2 := json.Unmarshal([]byte(cat.CanonicalJSON), &wrapped); err2 != nil || wrapped.Capabilities == nil {
			return nil, nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: invalid projected capability catalog")
		}
		caps = *wrapped.Capabilities
		respResources = wrapped.ResponseResources
	}
	now, exp, err := pepLease(provider, pep, 30*time.Second)
	if err != nil {
		return nil, nil, nil, time.Time{}, time.Time{}, err
	}
	return cat, caps, respResources, now, exp, nil
}

func (p *PartitionPDP) httpCatalogWithPEP(ctx context.Context, provider string, pep ProjectedPEPClient, pin *slotPin) (ActiveHttpCapabilityCatalog, error) {
	return buildActiveHTTPCatalogWithPEP(ctx, p.learner, provider, pep, pin)
}

func buildActiveHTTPCatalogWithPEP(ctx context.Context, learner *PartitionLearner, provider string, pep ProjectedPEPClient, pin *slotPin) (ActiveHttpCapabilityCatalog, error) {
	cat, caps, respResources, now, exp, err := decodeProjectedCatalog[HttpCapability](ctx, learner, "http_capability_active", provider, pep, pin)
	if err != nil {
		return ActiveHttpCapabilityCatalog{}, err
	}
	return ActiveHttpCapabilityCatalog{
		SchemaVersion: 1, ProviderID: provider, PepClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, PEPPolicyRevision: pep.PolicyRevision,
		Generation: uint64(cat.Generation), CatalogDigest: cat.CatalogDigest,
		Capabilities: caps, ResponseResources: respResources,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: exp.Format(time.RFC3339Nano),
	}, nil
}

// BuildActiveHTTPCatalog returns the active user-mode HTTP capability catalog
// envelope (with PEP metadata and lease bounds) for this learner's provider.
func (p *PartitionLearner) BuildActiveHTTPCatalog(ctx context.Context, pepClientID string) (ActiveHttpCapabilityCatalog, error) {
	if p == nil || p.currentLearner() == nil {
		return ActiveHttpCapabilityCatalog{}, serviceError(503, "unavailable: partition learner is not initialized")
	}
	return runWithSlotPin(ctx, p, 0, func(pin *slotPin) (ActiveHttpCapabilityCatalog, error) {
		pep, err := activeUserPEPPinned(ctx, p, pepClientID, pin)
		if err != nil {
			return ActiveHttpCapabilityCatalog{}, err
		}
		return buildActiveHTTPCatalogWithPEP(ctx, p, p.providerID, pep, pin)
	})
}

func (p *PartitionPDP) ActiveHttpCapabilityCatalog(ctx context.Context, provider string) (ActiveHttpCapabilityCatalog, error) {
	if err := p.checkFreshAndProvider(ctx, provider); err != nil {
		return ActiveHttpCapabilityCatalog{}, err
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (ActiveHttpCapabilityCatalog, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return ActiveHttpCapabilityCatalog{}, err
		}
		return p.httpCatalogWithPEP(ctx, provider, pep, pin)
	})
}

func (p *PartitionPDP) grpcCatalogWithPEP(ctx context.Context, provider string, pep ProjectedPEPClient, pin *slotPin) (ActiveGRPCCatalog, error) {
	cat, caps, _, now, exp, err := decodeProjectedCatalog[GRPCCapability](ctx, p.learner, "grpc_capability_active", provider, pep, pin)
	if err != nil {
		return ActiveGRPCCatalog{}, err
	}
	return ActiveGRPCCatalog{
		SchemaVersion: 1, ProviderID: provider, PEPClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, PEPPolicyRevision: pep.PolicyRevision,
		Generation: uint64(cat.Generation), CatalogDigest: cat.CatalogDigest,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: exp.Format(time.RFC3339Nano), Capabilities: caps,
	}, nil
}

func (p *PartitionPDP) verifyTokenAndResolve(ctx context.Context, token, org, provider string, pep ProjectedPEPClient, credSub, credAud string, pin *slotPin) (ExternalIdentity, string, string, time.Time, time.Time, error) {
	identity, err := p.verifier.Verify(ctx, token)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	audience := identity.TokenAudience
	if audience == "" {
		audience = identity.TokenClientID
	}
	if (credSub != "" || credAud != "") && (identity.ExternalUserID != credSub || audience != credAud) {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, serviceError(403, "forbidden: provider credential principal mismatch")
	}
	userID, err := p.resolveLocalUser(ctx, identity, org, pin)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	now, expires, err := pepLease(provider, pep, 5*time.Second)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	return identity, audience, userID, now, expires, nil
}

func decisionReason(allowed bool) string {
	if allowed {
		return "granted"
	}
	return "no_matching_binding"
}

func (p *PartitionPDP) ActiveGRPCCapabilityCatalog(ctx context.Context, provider string) (ActiveGRPCCatalog, error) {
	if err := p.checkFreshAndProvider(ctx, provider); err != nil {
		return ActiveGRPCCatalog{}, err
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (ActiveGRPCCatalog, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return ActiveGRPCCatalog{}, err
		}
		return p.grpcCatalogWithPEP(ctx, provider, pep, pin)
	})
}

func parseProjectionWindowTime(raw any) (time.Time, bool) {
	if raw == nil {
		return time.Time{}, false
	}
	s, ok := raw.(string)
	if !ok || s == "" || !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func earliestFutureBoundary(current time.Time, vfRaw, vuRaw any, now time.Time) time.Time {
	vf, hasVF := parseProjectionWindowTime(vfRaw)
	vu, hasVU := parseProjectionWindowTime(vuRaw)
	// If already expired (now > vu), this row can never transition again.
	if hasVU && now.After(vu) {
		return current
	}
	// If valid_from is in the future (vf > now) and not already after valid_until, record vf.
	if hasVF && now.Before(vf) {
		if !hasVU || !vf.After(vu) {
			if current.IsZero() || vf.Before(current) {
				current = vf
			}
		}
		return current
	}
	// Currently active row with valid_until >= now: transitions to expired strictly after vu.
	if hasVU {
		exp := vu.Add(time.Nanosecond)
		if current.IsZero() || exp.Before(current) {
			current = exp
		}
	}
	return current
}

func (p *PartitionPDP) isActionAllowedWithBoundary(ctx context.Context, userID, org, actionID, resourceType, resourceID string, pin *slotPin) (bool, time.Time, error) {
	now := time.Now().UTC()
	res, err := p.learner.Query(ctx, "local",
		`SELECT valid_from, valid_until FROM provider_authz_projection rb
		 WHERE rb.entry_kind='role_binding'
		   AND rb.partition_id=?
		   AND rb.organization_id=?
		   AND `+partitionRoleActionSQL+`
		   AND rb.resource_type=?
		   AND rb.resource_id=?
		   AND rb.allow=1
		   AND (
		     (rb.subject_type='user' AND rb.subject_id=?) OR
		     (rb.subject_type='organization' AND rb.subject_id=?) OR
		     (rb.subject_type='group' AND EXISTS (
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
		     WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
		   )`,
		p.learner.ProviderID(), org, actionID, resourceType, resourceID,
		userID, org, p.learner.ProviderID(), org, userID, p.learner.ProviderID())
	if err != nil {
		return false, time.Time{}, serviceError(503, "unavailable: authorization projection query failed")
	}
	if err := pin.check(res.AppliedSlot); err != nil {
		return false, time.Time{}, err
	}
	var allowed bool
	var nextBoundary time.Time
	for _, row := range res.Rows {
		nextBoundary = earliestFutureBoundary(nextBoundary, row[0], row[1], now)
		if rowWindowValid(row[0], row[1], now) {
			allowed = true
		}
	}
	return allowed, nextBoundary, nil
}

func (p *PartitionPDP) resolveRecordScopePinned(ctx context.Context, userID, org string, cap HttpCapability, pin *slotPin) (*ScopeSnapshot, error) {
	if cap.ActionID == nil || cap.Resource == nil || cap.RecordScope == nil {
		return nil, serviceError(503, "authorized record scope capability is incomplete")
	}
	actionID := *cap.ActionID
	resourceType := cap.Resource.ResourceType
	containerKey := ""
	if cs := cap.RecordScope.ContainerScope; cs != nil {
		containerKey = cs.ResourceType + "\x00" + cs.ResourceID + "\x00" + cs.ActionID
	}

	now := time.Now().UTC()
	if pin != nil && pin.set {
		key := scopeCacheKey{
			source:       pin.source,
			revision:     pin.revision,
			slot:         pin.slot,
			orgID:        org,
			userID:       userID,
			actionID:     actionID,
			resourceType: resourceType,
			containerKey: containerKey,
		}
		p.scopeMu.RLock()
		if p.scopeSource == pin.source && p.scopeSlot == pin.slot {
			if cached, ok := p.scopeCache[key]; ok && (cached.nextWindowBoundary.IsZero() || now.Before(cached.nextWindowBoundary)) {
				p.scopeMu.RUnlock()
				return cached, nil
			}
		}
		p.scopeMu.RUnlock()
	}

	var (
		containerAllowed bool
		minBoundary      time.Time
		sortedIDs        []string
		idSet            map[string]struct{}
		slot             uint64
	)
	if cs := cap.RecordScope.ContainerScope; cs != nil {
		ok, cBoundary, err := p.isActionAllowedWithBoundary(ctx, userID, org, cs.ActionID, cs.ResourceType, cs.ResourceID, pin)
		if err != nil {
			return nil, err
		}
		containerAllowed = ok
		minBoundary = cBoundary
	}
	if pin != nil && pin.set {
		slot = pin.slot
	}
	if !containerAllowed {
		res, err := p.learner.Query(ctx, "local",
			`SELECT rb.resource_id, rb.valid_from, rb.valid_until FROM provider_authz_projection rb
			 WHERE rb.entry_kind='role_binding'
			   AND rb.partition_id=?
			   AND rb.organization_id=?
			   AND `+partitionRoleActionSQL+`
			   AND rb.resource_type=?
			   AND rb.allow=1
			   AND (
			     (rb.subject_type='user' AND rb.subject_id=?) OR
			     (rb.subject_type='organization' AND rb.subject_id=?) OR
			     (rb.subject_type='group' AND EXISTS (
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
			     WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
			   )`,
			p.learner.ProviderID(), org, actionID, resourceType,
			userID, org, p.learner.ProviderID(), org, userID, p.learner.ProviderID())
		if err != nil {
			return nil, serviceError(503, "unavailable: record scope projection query failed")
		}
		if err := pin.check(res.AppliedSlot); err != nil {
			return nil, err
		}
		slot = res.AppliedSlot
		idSet = make(map[string]struct{}, len(res.Rows))
		for _, row := range res.Rows {
			minBoundary = earliestFutureBoundary(minBoundary, row[1], row[2], now)
			if !rowWindowValid(row[1], row[2], now) {
				continue
			}
			rid, ok := row[0].(string)
			if !ok || rid == "" {
				continue
			}
			if _, exists := idSet[rid]; !exists {
				idSet[rid] = struct{}{}
				sortedIDs = append(sortedIDs, rid)
			}
		}
		sort.Strings(sortedIDs)
	}
	if sortedIDs == nil {
		sortedIDs = []string{}
	}
	snap := &ScopeSnapshot{
		slot:               slot,
		nextWindowBoundary: minBoundary,
		containerAllowed:   containerAllowed,
		sortedIDs:          sortedIDs,
		idSet:              idSet,
	}
	if slot > 0 && pin != nil {
		key := scopeCacheKey{
			source:       pin.source,
			revision:     pin.revision,
			slot:         slot,
			orgID:        org,
			userID:       userID,
			actionID:     actionID,
			resourceType: resourceType,
			containerKey: containerKey,
		}
		p.scopeMu.Lock()
		if pin.source != p.scopeSource || slot > p.scopeSlot {
			p.scopeSource = pin.source
			p.scopeSlot = slot
			p.scopeCache = make(map[scopeCacheKey]*ScopeSnapshot)
		} else if slot < p.scopeSlot {
			p.scopeMu.Unlock()
			return snap, nil
		} else if p.scopeCache == nil {
			p.scopeCache = make(map[scopeCacheKey]*ScopeSnapshot)
		} else if len(p.scopeCache) >= maxScopeCacheEntries {
			clear(p.scopeCache)
		}
		p.scopeCache[key] = snap
		p.scopeMu.Unlock()
	}
	return snap, nil
}

func (p *PartitionPDP) checkResourcesBatchPinned(ctx context.Context, userID, org string, checks []AuthorizationCheck, pin *slotPin) ([]bool, error) {
	if len(checks) == 0 {
		return []bool{}, nil
	}
	type tupleKey struct {
		actionID     string
		resourceType string
		resourceID   string
	}
	unique := make([]tupleKey, 0, len(checks))
	seen := make(map[tupleKey]int, len(checks))
	for _, c := range checks {
		k := tupleKey{actionID: c.Action, resourceType: c.Resource.ResourceType, resourceID: c.Resource.ID}
		if _, ok := seen[k]; !ok {
			seen[k] = len(unique)
			unique = append(unique, k)
		}
	}
	uniqueAllowed := make([]bool, len(unique))
	// Group unique checks by (actionID, resourceType) so each group runs 1 IN-list SQLite query.
	type groupKey struct {
		actionID     string
		resourceType string
	}
	groups := make(map[groupKey][]int)
	for idx, k := range unique {
		gk := groupKey{actionID: k.actionID, resourceType: k.resourceType}
		groups[gk] = append(groups[gk], idx)
	}
	now := time.Now().UTC()
	for gk, idxs := range groups {
		const chunkSize = 200
		for start := 0; start < len(idxs); start += chunkSize {
			end := start + chunkSize
			if end > len(idxs) {
				end = len(idxs)
			}
			chunk := idxs[start:end]
			placeholders := strings.Repeat("?,", len(chunk))
			placeholders = placeholders[:len(placeholders)-1]
			args := make([]any, 0, 10+len(chunk))
			args = append(args, p.learner.ProviderID(), org, gk.actionID, gk.resourceType)
			for _, uIdx := range chunk {
				args = append(args, unique[uIdx].resourceID)
			}
			args = append(args, userID, org, p.learner.ProviderID(), org, userID, p.learner.ProviderID())
			res, err := p.learner.Query(ctx, "local",
				`SELECT rb.resource_id, rb.valid_from, rb.valid_until FROM provider_authz_projection rb
				 WHERE rb.entry_kind='role_binding'
				   AND rb.partition_id=?
				   AND rb.organization_id=?
				   AND `+partitionRoleActionSQL+`
				   AND rb.resource_type=?
				   AND rb.resource_id IN (`+placeholders+`)
				   AND rb.allow=1
				   AND (
				     (rb.subject_type='user' AND rb.subject_id=?) OR
				     (rb.subject_type='organization' AND rb.subject_id=?) OR
				     (rb.subject_type='group' AND EXISTS (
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
				     WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
				   )`,
				args...)
			if err != nil {
				return nil, serviceError(503, "unavailable: batch authorization projection query failed")
			}
			if err := pin.check(res.AppliedSlot); err != nil {
				return nil, err
			}
			for _, row := range res.Rows {
				if !rowWindowValid(row[1], row[2], now) {
					continue
				}
				rid, ok := row[0].(string)
				if !ok {
					continue
				}
				if uIdx, ok := seen[tupleKey{actionID: gk.actionID, resourceType: gk.resourceType, resourceID: rid}]; ok {
					uniqueAllowed[uIdx] = true
				}
			}
		}
	}
	out := make([]bool, len(checks))
	for i, c := range checks {
		uIdx := seen[tupleKey{actionID: c.Action, resourceType: c.Resource.ResourceType, resourceID: c.Resource.ID}]
		out[i] = uniqueAllowed[uIdx]
	}
	return out, nil
}

// ResolveRecordScope evaluates and returns a slot-pinned ScopeSnapshot directly
// in memory for in-process callers (such as Exposure embedding pkg/pdp).
func (p *PartitionPDP) ResolveRecordScope(ctx context.Context, token, org, provider, capabilityID string, capabilityVersion uint64) (*ScopeSnapshot, error) {
	token = strings.TrimSpace(token)
	org = strings.TrimSpace(org)
	if token == "" {
		return nil, serviceError(401, "unauthorized: missing bearer token")
	}
	if err := p.checkFreshAndProvider(ctx, provider); err != nil {
		return nil, err
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (*ScopeSnapshot, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return nil, err
		}
		cat, err := p.httpCatalogWithPEP(ctx, provider, pep, pin)
		if err != nil {
			return nil, err
		}
		var matched *HttpCapability
		for i := range cat.Capabilities {
			c := &cat.Capabilities[i]
			if c.Enabled && c.CapabilityID == capabilityID && c.Version == capabilityVersion {
				matched = c
				break
			}
		}
		if matched == nil || matched.RecordScope == nil {
			return nil, serviceError(403, "forbidden: record-scope capability is not active")
		}
		_, _, userID, _, _, err := p.verifyTokenAndResolve(ctx, token, org, provider, pep, "", "", pin)
		if err != nil {
			return nil, err
		}
		return p.resolveRecordScopePinned(ctx, userID, org, *matched, pin)
	})
}

// VerifyResponseReferences evaluates per-reference authorization for an expanded
// HTTP response in-process on a single pinned AppliedSlot, returning the per-reference
// allow mask and whether all references were allowed.
func (p *PartitionPDP) VerifyResponseReferences(ctx context.Context, token, org string, in HttpCapabilityDecisionInput) ([]bool, bool, error) {
	token = strings.TrimSpace(token)
	org = strings.TrimSpace(org)
	if token == "" {
		return nil, false, serviceError(401, "unauthorized: missing bearer token")
	}
	if in.WireVersion != 2 {
		return nil, false, serviceError(400, "unsupported HTTP capability wire version")
	}
	if err := p.checkFreshAndProvider(ctx, in.ProviderID); err != nil {
		return nil, false, err
	}
	if CredentialDigest(token) != in.ProviderCredentialDigest {
		return nil, false, serviceError(403, "forbidden: provider credential digest mismatch")
	}
	type result struct {
		mask []bool
		all  bool
	}
	res, err := runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (result, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return result{}, err
		}
		if in.PEPClientID != pep.PepClientID || in.PEPPolicyRevision != pep.PolicyRevision {
			return result{}, serviceError(403, "forbidden: HTTP PEP policy binding mismatch")
		}
		cat, err := p.httpCatalogWithPEP(ctx, in.ProviderID, pep, pin)
		if err != nil {
			return result{}, err
		}
		if cat.Generation != in.CatalogGeneration || cat.CatalogDigest != in.CatalogDigest {
			return result{}, serviceError(403, "forbidden: stale HTTP capability catalog")
		}
		var matched *HttpCapability
		for i := range cat.Capabilities {
			c := &cat.Capabilities[i]
			if c.Enabled && c.CapabilityID == in.CapabilityID && c.Version == in.CapabilityVersion {
				matched = c
				break
			}
		}
		if matched == nil || matched.ResponseAuthorization == nil {
			return result{}, serviceError(403, "forbidden: response capability is inactive")
		}
		if matched.AccessMode != "authorized" {
			return result{}, serviceError(403, "forbidden: HTTP capability is not authorized mode")
		}
		if matched.Batch != nil {
			return result{}, serviceError(412, "precondition failed: partition PDP does not support batch capabilities")
		}
		if matched.ActionID == nil || matched.Resource == nil {
			return result{}, serviceError(503, "authorized capability action or resource missing")
		}
		if err := validateHTTPRequestEvidence(*matched, in); err != nil {
			return result{}, err
		}
		_, _, userID, _, _, err := p.verifyTokenAndResolve(ctx, token, org, in.ProviderID, pep, in.ProviderCredential.Subject, in.ProviderCredential.Audience, pin)
		if err != nil {
			return result{}, err
		}
		mask, all, err := p.evaluateResponseReferencesPinned(ctx, userID, org, *matched, cat.ResponseResources, in, pin)
		return result{mask: mask, all: all}, err
	})
	return res.mask, res.all, err
}

func (p *PartitionPDP) evaluateResponseReferencesPinned(ctx context.Context, userID, org string, cap HttpCapability, resources []HttpResponseResource, in HttpCapabilityDecisionInput, pin *slotPin) ([]bool, bool, error) {
	checks, err := validateResponseEvidence(cap, resources, in)
	if err != nil {
		return nil, false, err
	}
	mask := make([]bool, len(checks))
	var childIdxs []int
	var childChecks []AuthorizationCheck

	if cap.RecordScope != nil {
		snap, err := p.resolveRecordScopePinned(ctx, userID, org, cap, pin)
		if err != nil {
			return nil, false, err
		}
		for i, ref := range in.ResponseReferences {
			if ref.ParentIndex == nil {
				mask[i] = snap.Contains(ref.ID)
			} else {
				childIdxs = append(childIdxs, i)
				childChecks = append(childChecks, checks[i])
			}
		}
	} else {
		rootOK, err := p.isActionAllowed(ctx, userID, org, *cap.ActionID, cap.Resource.ResourceType, in.ResourceID, pin)
		if err != nil {
			return nil, false, err
		}
		if !rootOK {
			return mask, false, nil
		}
		for i := range checks {
			childIdxs = append(childIdxs, i)
			childChecks = append(childChecks, checks[i])
		}
	}

	if len(childChecks) > 0 {
		childAllowed, err := p.checkResourcesBatchPinned(ctx, userID, org, childChecks, pin)
		if err != nil {
			return nil, false, err
		}
		for j, idx := range childIdxs {
			mask[idx] = childAllowed[j]
		}
	}

	all := true
	for _, ok := range mask {
		if !ok {
			all = false
			break
		}
	}
	return mask, all, nil
}

func (p *PartitionPDP) DecideHttpCapability(ctx context.Context, token, org string, in HttpCapabilityDecisionInput) (HttpCapabilityDecision, error) {
	token = strings.TrimSpace(token)
	org = strings.TrimSpace(org)
	if token == "" {
		return HttpCapabilityDecision{}, serviceError(401, "unauthorized: missing bearer token")
	}
	if in.WireVersion != 2 {
		return HttpCapabilityDecision{}, serviceError(400, "unsupported HTTP capability wire version")
	}
	if err := p.checkFreshAndProvider(ctx, in.ProviderID); err != nil {
		return HttpCapabilityDecision{}, err
	}
	if CredentialDigest(token) != in.ProviderCredentialDigest {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: provider credential digest mismatch")
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (HttpCapabilityDecision, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		if in.PEPClientID != pep.PepClientID || in.PEPPolicyRevision != pep.PolicyRevision {
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP PEP policy binding mismatch")
		}
		cat, err := p.httpCatalogWithPEP(ctx, in.ProviderID, pep, pin)
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		if cat.Generation != in.CatalogGeneration || cat.CatalogDigest != in.CatalogDigest {
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: stale HTTP capability catalog")
		}
		var matched *HttpCapability
		for i := range cat.Capabilities {
			c := &cat.Capabilities[i]
			if c.Enabled && c.CapabilityID == in.CapabilityID && c.Version == in.CapabilityVersion {
				matched = c
				break
			}
		}
		if matched == nil {
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP capability is not active")
		}
		if matched.AccessMode != "authorized" {
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP capability is not authorized mode")
		}
		if matched.Batch != nil {
			return HttpCapabilityDecision{}, serviceError(412, "precondition failed: partition PDP does not support batch capabilities")
		}
		if matched.ResponseAuthorization == nil && (in.ResponseDigest != "" || in.ResponseLength != 0 || in.ResponseReferencesDigest != "" || len(in.ResponseReferences) != 0) {
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: unexpected response evidence")
		}
		if matched.ActionID == nil || matched.Resource == nil {
			return HttpCapabilityDecision{}, serviceError(503, "authorized capability action or resource missing")
		}
		if _, err := responseExpansionPaths(*matched, cat.ResponseResources, in.CanonicalQuery); err != nil {
			return HttpCapabilityDecision{}, err
		}
		if err := validateHTTPRequestEvidence(*matched, in); err != nil {
			return HttpCapabilityDecision{}, err
		}
		identity, audience, userID, now, expires, err := p.verifyTokenAndResolve(ctx, token, org, in.ProviderID, pep, in.ProviderCredential.Subject, in.ProviderCredential.Audience, pin)
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		var (
			allowed bool
			reason  string
			scope   *HttpRecordScope
		)
		switch {
		case in.ResponseDigest != "":
			_, allOK, err := p.evaluateResponseReferencesPinned(ctx, userID, org, *matched, cat.ResponseResources, in, pin)
			if err != nil {
				return HttpCapabilityDecision{}, err
			}
			allowed = allOK
			if allowed {
				reason = "response_allowed"
			} else {
				reason = "response_denied"
			}
		case in.ResponseLength != 0 || in.ResponseReferencesDigest != "" || len(in.ResponseReferences) != 0:
			return HttpCapabilityDecision{}, serviceError(403, "forbidden: incomplete response evidence")
		case matched.RecordScope != nil:
			snap, err := p.resolveRecordScopePinned(ctx, userID, org, *matched, pin)
			if err != nil {
				return HttpCapabilityDecision{}, err
			}
			switch {
			case snap.ContainerAllowed():
				scope = &HttpRecordScope{IDs: []string{}, ContainerAllowed: true}
			case uint64(snap.Len()) > matched.RecordScope.MaxIDs:
				if matched.RecordScope.ResponseEnvelope != nil {
					scope = &HttpRecordScope{IDs: []string{}, Overflow: true}
				} else {
					return HttpCapabilityDecision{}, serviceError(503, "record scope authorized identifier limit exceeded")
				}
			default:
				ids := snap.SortedIDs()
				for _, id := range ids {
					if id == "" || boundedUTF8(id, 256) != nil {
						return HttpCapabilityDecision{}, serviceError(503, "record scope has an unsupported resource identifier")
					}
				}
				scope = &HttpRecordScope{IDs: ids}
			}
			allowed, reason = true, "record_scope"
		default:
			allowed, err = p.isActionAllowed(ctx, userID, org, *matched.ActionID, matched.Resource.ResourceType, in.ResourceID, pin)
			if err != nil {
				return HttpCapabilityDecision{}, err
			}
			reason = decisionReason(allowed)
		}
		return HttpCapabilityDecision{
			WireVersion:              in.WireVersion,
			PEPPolicyRevision:        pep.PolicyRevision,
			Allowed:                  allowed,
			Reason:                   reason,
			ProviderID:               in.ProviderID,
			PEPClientID:              in.PEPClientID,
			CatalogGeneration:        in.CatalogGeneration,
			CatalogDigest:            in.CatalogDigest,
			CapabilityID:             in.CapabilityID,
			CapabilityVersion:        in.CapabilityVersion,
			ContractDigest:           in.ContractDigest,
			ActionID:                 *matched.ActionID,
			ResourceType:             in.ResourceType,
			ResourceID:               in.ResourceID,
			Method:                   in.Method,
			CanonicalPath:            in.CanonicalPath,
			CanonicalQueryDigest:     in.CanonicalQueryDigest,
			ForwardedHeaderDigest:    in.ForwardedHeaderDigest,
			BodyDigest:               in.BodyDigest,
			BodyLength:               in.BodyLength,
			ProviderCredentialDigest: in.ProviderCredentialDigest,
			ProviderSubject:          identity.ExternalUserID,
			ProviderAudience:         audience,
			RequestBinding:           in.RequestBinding,
			PrincipalDigest:          ExposurePrincipalDigest(userID, org, ""),
			IssuedAt:                 now.Format(time.RFC3339Nano),
			ExpiresAt:                expires.Format(time.RFC3339Nano),
			RecordScope:              scope,
			ResponseDigest:           in.ResponseDigest,
			ResponseLength:           in.ResponseLength,
			ResponseReferencesDigest: in.ResponseReferencesDigest,
		}, nil
	})
}

func (p *PartitionPDP) DecideGRPCCapability(ctx context.Context, token, org string, in GRPCCapabilityDecisionInput) (GRPCCapabilityDecision, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return GRPCCapabilityDecision{}, serviceError(401, "unauthorized: missing bearer token")
	}
	if err := exactValue("organizationId", org, 256); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if err := validateGRPCRequestEvidence(in); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if err := p.checkFreshAndProvider(ctx, in.ProviderID); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if CredentialDigest(token) != in.ProviderCredentialDigest {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: provider credential digest mismatch")
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (GRPCCapabilityDecision, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return GRPCCapabilityDecision{}, err
		}
		if pep.PepClientID != in.PEPClientID || pep.PolicyRevision != in.PEPPolicyRevision {
			return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC PEP policy binding mismatch")
		}
		cat, err := p.grpcCatalogWithPEP(ctx, in.ProviderID, pep, pin)
		if err != nil {
			return GRPCCapabilityDecision{}, err
		}
		if cat.Generation != in.CatalogGeneration || cat.CatalogDigest != in.CatalogDigest {
			return GRPCCapabilityDecision{}, serviceError(403, "forbidden: stale gRPC capability catalog")
		}
		var matched *GRPCCapability
		for i := range cat.Capabilities {
			c := &cat.Capabilities[i]
			if c.Enabled && c.CapabilityID == in.CapabilityID && c.Version == in.CapabilityVersion {
				matched = c
				break
			}
		}
		if matched == nil {
			return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC capability is not active")
		}
		if in.ContractDigest != matched.ContractDigest || in.FullMethod != matched.FullMethod ||
			in.DescriptorDigest != matched.DescriptorDigest || in.ResourceType != matched.ResourceType ||
			in.ResourceID != matched.ResourceID || matched.MaxMessageBytes == 0 || in.MessageLength > matched.MaxMessageBytes {
			return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC capability evidence mismatch")
		}
		identity, audience, userID, now, expires, err := p.verifyTokenAndResolve(ctx, token, org, in.ProviderID, pep, in.ProviderCredential.Subject, in.ProviderCredential.Audience, pin)
		if err != nil {
			return GRPCCapabilityDecision{}, err
		}
		allowed, err := p.isActionAllowed(ctx, userID, org, matched.ActionID, matched.ResourceType, matched.ResourceID, pin)
		if err != nil {
			return GRPCCapabilityDecision{}, err
		}
		reason := decisionReason(allowed)
		outIn := in
		outIn.ProviderCredential = GRPCCredentialEvidence{Subject: identity.ExternalUserID, Audience: audience}
		return GRPCCapabilityDecision{
			GRPCCapabilityDecisionInput: outIn,
			Allowed:                     allowed,
			Reason:                      reason,
			ActionID:                    matched.ActionID,
			OrganizationID:              org,
			PrincipalDigest:             ExposurePrincipalDigest(userID, org, ""),
			IssuedAt:                    now.Format(time.RFC3339Nano),
			ExpiresAt:                   expires.Format(time.RFC3339Nano),
		}, nil
	})
}

func (p *PartitionPDP) UserBatchCheck(ctx context.Context, bearer, org, provider string, checks []ApplicationAuthorizationCheck) (UserBatchCheckResult, error) {
	if len(checks) > 1000 {
		return UserBatchCheckResult{}, serviceError(400, "checks must contain at most 1000 items")
	}
	provider = strings.TrimSpace(provider)
	org = strings.TrimSpace(org)
	if provider == "" || org == "" {
		return UserBatchCheckResult{}, serviceError(400, "provider and organization are required")
	}
	if err := p.checkFreshAndProvider(ctx, provider); err != nil {
		return UserBatchCheckResult{}, err
	}
	identity, err := p.verifier.Verify(ctx, bearer)
	if err != nil {
		return UserBatchCheckResult{}, err
	}
	for _, check := range checks {
		if strings.TrimSpace(check.Resource.ProviderID) != provider {
			return UserBatchCheckResult{}, serviceError(400, "resource provider must match path provider")
		}
		if strings.TrimSpace(check.Action) == "" || strings.TrimSpace(check.Resource.ResourceType) == "" || strings.TrimSpace(check.Resource.ID) == "" {
			return UserBatchCheckResult{}, serviceError(400, "action and resource type and id are required")
		}
	}
	return runWithSlotPin(ctx, p.learner, p.cfg.MaxStaleness, func(pin *slotPin) (UserBatchCheckResult, error) {
		pep, err := activeUserPEPPinned(ctx, p.learner, p.cfg.PEPClientID, pin)
		if err != nil {
			return UserBatchCheckResult{}, err
		}
		userID, err := p.resolveLocalUser(ctx, identity, org, pin)
		if err != nil {
			return UserBatchCheckResult{}, err
		}
		authChecks := make([]AuthorizationCheck, len(checks))
		for i, check := range checks {
			authChecks[i] = AuthorizationCheck{
				Action: strings.TrimSpace(check.Action),
				Resource: AuthorizationResource{
					ProviderID:   provider,
					ResourceType: strings.TrimSpace(check.Resource.ResourceType),
					ID:           strings.TrimSpace(check.Resource.ID),
				},
			}
		}
		allowedMask, err := p.checkUserBatchPinned(ctx, userID, org, authChecks, pin)
		if err != nil {
			return UserBatchCheckResult{}, err
		}
		results := make([]AuthorizationDecision, len(checks))
		for i, allowed := range allowedMask {
			results[i] = AuthorizationDecision{Allowed: allowed, Reason: decisionReason(allowed)}
		}
		return UserBatchCheckResult{Results: results, PEPPolicyRevision: pep.PolicyRevision}, nil
	})
}
