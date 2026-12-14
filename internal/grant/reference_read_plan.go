package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/rhiza"
)

// referenceQueryBatch is bound only to the official SDK once qualified. It must
// return ALL ordered results from ONE guarded generation-bound read snapshot,
// or an error. Query loops and matching AppliedSlots do not implement it.
type referenceQueryBatch interface {
	QueryBatch(context.Context, []rhiza.QueryRequest) ([]rhiza.QueryResponse, error)
}

const (
	maxReferencePlanQueries = 32
	// Includes the existing 1000 record-scope candidates, 200 graph references,
	// root and up to 40 interpreted batch children; not a public API limit change.
	maxReferencePlanChecks = 1250
	maxReferencePlanBytes  = 2 << 20
)

type referenceCapabilityHint struct {
	ID       string `json:"id"`
	Version  uint64 `json:"version"`
	Contract string `json:"contract"`
	Action   string `json:"action"`
}
type referenceCatalogHint struct {
	Kind, ProviderID, Digest string
	// Content fingerprint of the exact canonical artifact used for preparation,
	// not an engine snapshot/generation proof. Rechecked from final batch rows.
	CanonicalDigest string
	Generation      uint64
	Capabilities    []referenceCapabilityHint
}
type referencePrincipalHint struct {
	Identity               ExternalIdentityMaterialization
	UserID, OrganizationID string
	ApplicationID          *string
	// Nil uses a server-configured application ID. Otherwise recheck the
	// verified token-client binding along with readiness in the final batch.
	ApplicationClientID *string
	PEP                 ProviderPepClient
	Catalog             *referenceCatalogHint
}
type referenceCandidateHint struct {
	ProviderID, ResourceType, OrganizationID string
	IDs                                      []string
}
type referencePlanGuard struct {
	index           int
	kind            string
	candidateIDs    []string
	canonicalDigest string
}
type referencePlanChunk struct{ index, count int }
type referenceAuthorizationPlan struct {
	queries      []rhiza.QueryRequest
	guards       []referencePlanGuard
	chunks       []referencePlanChunk
	pep          *ProviderPepClient
	count, bytes int
}

// Preparation supplies hints only. Guards recheck those exact bindings inside
// the SAME official batch as all final decision chunks. This is a domain read
// plan, not a transaction/fencing implementation or a long-lived read handle.
func buildReferenceAuthorizationPlan(checks []UserActionCheck, principal *referencePrincipalHint, candidates *referenceCandidateHint) (*referenceAuthorizationPlan, error) {
	if len(checks) > maxReferencePlanChecks {
		return nil, serviceError(400, "reference authorization plan exceeds check bound")
	}
	p := &referenceAuthorizationPlan{count: len(checks)}
	if principal != nil {
		h := *principal
		if h.UserID == "" || h.OrganizationID == "" || h.Identity.Provider == "" || h.Identity.ExternalUserID == "" || h.PEP.ProviderID == "" || h.PEP.PepClientID == "" || h.PEP.PolicyRevision <= 0 {
			return nil, serviceError(400, "incomplete reference principal hints")
		}
		if err := requireActivePEP(h.PEP, time.Now()); err != nil {
			return nil, err
		}
		if h.PEP.AuthorizationMode != "user" && h.PEP.AuthorizationMode != "application" {
			return nil, serviceError(400, "invalid reference PEP mode")
		}
		if (h.PEP.AuthorizationMode == "application") != (h.ApplicationID != nil) {
			return nil, serviceError(400, "reference application mode and principal do not match")
		}
		if h.ApplicationClientID != nil && h.ApplicationID == nil {
			return nil, serviceError(400, "reference token client binding requires an application")
		}
		if h.ApplicationID != nil && h.PEP.ApplicationID != "" && *h.ApplicationID != h.PEP.ApplicationID {
			return nil, serviceError(400, "reference application differs from configured PEP application")
		}
		for _, c := range checks {
			if c.UserID != h.UserID || c.OrganizationID != h.OrganizationID || c.ProviderID != h.PEP.ProviderID || !reflect.DeepEqual(c.ApplicationID, h.ApplicationID) {
				return nil, serviceError(400, "reference checks do not match prepared principal")
			}
		}
		q := `SELECT 1 AS valid FROM users u JOIN user_identities i ON i.user_id=u.id
 JOIN organization_memberships m ON m.user_id=u.id AND m.organization_id=?
 JOIN organizations o ON o.id=m.organization_id
 WHERE i.provider=? AND i.issuer=? AND i.collection_id=? AND i.external_user_id=?
 AND u.id=? AND u.active=1 AND m.status='active' AND o.inactivated_at IS NULL`
		if err := p.guard("identity", q, []any{h.OrganizationID, h.Identity.Provider, h.Identity.Issuer, h.Identity.CollectionID, h.Identity.ExternalUserID, h.UserID}); err != nil {
			return nil, err
		}
		q = `SELECT 1 AS valid FROM provider_pep_clients pc JOIN service_providers sp ON sp.id=pc.provider_id AND sp.active=1
 WHERE pc.provider_id=? AND pc.pep_client_id=? AND pc.lifecycle='active'
 AND pc.authorization_mode=? AND pc.policy_revision=?
 AND NULLIF(pc.application_id,'') IS NULLIF(?,'') AND pc.valid_until IS ?`
		if err := p.guard("PEP", q, []any{h.PEP.ProviderID, h.PEP.PepClientID, h.PEP.AuthorizationMode, h.PEP.PolicyRevision, h.PEP.ApplicationID, h.PEP.ValidUntil}); err != nil {
			return nil, err
		}
		pep := h.PEP
		if pep.ValidUntil != nil {
			v := *pep.ValidUntil
			pep.ValidUntil = &v
		}
		p.pep = &pep
		if h.ApplicationID != nil {
			if *h.ApplicationID == "" {
				return nil, serviceError(400, "empty reference application hint")
			}
			query := `SELECT 1 AS valid FROM applications WHERE id=? AND organization_id=? AND active=1 AND provisioning_status='ready'`
			args := []any{*h.ApplicationID, h.OrganizationID}
			if h.ApplicationClientID != nil {
				if *h.ApplicationClientID == "" {
					return nil, serviceError(400, "empty reference token client binding")
				}
				query += " AND rauthy_client_id=?"
				args = append(args, *h.ApplicationClientID)
			}
			if err := p.guard("application", query, args); err != nil {
				return nil, err
			}
		}
		if h.Catalog != nil {
			if h.Catalog.ProviderID != h.PEP.ProviderID {
				return nil, serviceError(400, "reference catalog provider mismatch")
			}
			if err := p.catalogGuard(*h.Catalog); err != nil {
				return nil, err
			}
		}
	}
	if candidates != nil {
		h := *candidates
		if principal == nil || h.ProviderID != principal.PEP.ProviderID || h.OrganizationID != principal.OrganizationID || h.ResourceType == "" || len(h.IDs) > 1000 {
			return nil, serviceError(400, "invalid reference candidate hints")
		}
		for i, id := range h.IDs {
			if id == "" || (i > 0 && id <= h.IDs[i-1]) {
				return nil, serviceError(400, "reference candidates must be sorted unique IDs")
			}
		}
		index, err := p.add(`SELECT DISTINCT resource_id FROM role_bindings WHERE provider_id=? AND resource_type=? AND subject_organization_id=? AND state='active' ORDER BY resource_id LIMIT 1001`, []any{h.ProviderID, h.ResourceType, h.OrganizationID})
		if err != nil {
			return nil, err
		}
		p.guards = append(p.guards, referencePlanGuard{index: index, kind: "candidates", candidateIDs: append([]string(nil), h.IDs...)})
	}
	at := time.Now().UTC().Format(agreementTimeLayout)
	for start := 0; start < len(checks); start += authzBatchChunkSize {
		end := min(start+authzBatchChunkSize, len(checks))
		chunk := checks[start:end]
		for _, c := range chunk {
			if c.Consistency != "" && c.Consistency != ReadStrong {
				return nil, serviceError(400, "reference authorization requires strong reads")
			}
			if c.UserID == "" || c.OrganizationID == "" || c.ProviderID == "" || c.ResourceType == "" || c.ResourceID == "" || c.ActionID == "" {
				return nil, serviceError(400, "incomplete reference authorization tuple")
			}
		}
		q, args, err := referenceUserActionQuery(chunk, false, at)
		if err != nil {
			return nil, err
		}
		index, err := p.add(q, args)
		if err != nil {
			return nil, err
		}
		p.chunks = append(p.chunks, referencePlanChunk{index: index, count: len(chunk)})
	}
	// Even an empty trusted tuple plan performs one official guarded operation;
	// it cannot become a readiness/local-read based successful authorization.
	if len(p.queries) == 0 {
		if err := p.guard("empty", "SELECT 1 AS valid", nil); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *referenceAuthorizationPlan) catalogGuard(h referenceCatalogHint) error {
	if h.Generation == 0 || h.Generation > math.MaxInt64 || !validDigest(h.Digest) || !validDigest(h.CanonicalDigest) || len(h.Capabilities) == 0 || len(h.Capabilities) > 64 {
		return serviceError(400, "invalid reference catalog hints")
	}
	table := ""
	switch h.Kind {
	case "http":
		table = "provider_http_capability_"
	case "grpc":
		table = "provider_grpc_capability_"
	default:
		return serviceError(400, "invalid reference catalog kind")
	}
	for _, c := range h.Capabilities {
		if c.ID == "" || c.Version == 0 || c.Version > math.MaxInt64 || !validDigest(c.Contract) || c.Action == "" {
			return serviceError(400, "invalid reference capability hints")
		}
	}
	payload, err := json.Marshal(h.Capabilities)
	if err != nil {
		return err
	}
	if len(payload) > 60000 {
		return serviceError(400, "reference capability hints exceed SQL text bound")
	}
	q := `WITH RECURSIVE checked_catalog AS (SELECT s.canonical_json FROM ` + table + `active a JOIN ` + table + `sets s
 ON s.provider_id=a.provider_id AND s.generation=a.generation AND s.catalog_digest=a.catalog_digest
 JOIN service_providers sp ON sp.id=s.provider_id AND sp.active=1
 WHERE a.provider_id=? AND a.generation=? AND a.catalog_digest=?
 AND length(CAST(s.canonical_json AS BLOB))<=2097152
 AND NOT EXISTS(SELECT 1 FROM json_each(?) expected WHERE NOT EXISTS(
 SELECT 1 FROM json_each(s.canonical_json,'$.capabilities') c
 WHERE c.value->>'capabilityId'=expected.value->>'id'
 AND c.value->>'version'=expected.value->>'version'
 AND c.value->>'contractDigest'=expected.value->>'contract'
 AND c.value->>'actionId'=expected.value->>'action'
	AND json_type(c.value,'$.enabled')='true'))), chunks(payload,remaining,ordinal) AS (
	SELECT substr(canonical_json,1,15000),substr(canonical_json,15001),0 FROM checked_catalog
	UNION ALL SELECT substr(remaining,1,15000),substr(remaining,15001),ordinal+1 FROM chunks WHERE remaining<>'')
	SELECT payload,ordinal FROM chunks ORDER BY ordinal`
	index, err := p.add(q, []any{h.ProviderID, int64(h.Generation), h.Digest, string(payload)})
	if err != nil {
		return err
	}
	p.guards = append(p.guards, referencePlanGuard{index: index, kind: "catalog", canonicalDigest: h.CanonicalDigest})
	return nil
}
func (p *referenceAuthorizationPlan) guard(kind, q string, args []any) error {
	index, err := p.add(q, args)
	if err != nil {
		return err
	}
	p.guards = append(p.guards, referencePlanGuard{index: index, kind: kind})
	return nil
}
func (p *referenceAuthorizationPlan) add(q string, args []any) (int, error) {
	if len(p.queries) >= maxReferencePlanQueries {
		return 0, serviceError(400, "reference authorization plan exceeds query bound")
	}
	for _, arg := range args {
		switch v := arg.(type) {
		case uint64:
			if v > math.MaxInt64 {
				return 0, serviceError(400, "unsigned SQL argument exceeds signed SQL range")
			}
		case *uint64:
			if v != nil && *v > math.MaxInt64 {
				return 0, serviceError(400, "unsigned SQL argument exceeds signed SQL range")
			}
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return 0, serviceError(400, "non-finite SQL argument")
			}
		case float32:
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				return 0, serviceError(400, "non-finite SQL argument")
			}
		}
	}
	args = sqlArgs(args)
	size := len(q)
	for _, arg := range args {
		switch v := arg.(type) {
		case nil, int64, int32, int16, int8, float64, float32:
			size += 16
		case string:
			if !utf8.ValidString(v) {
				return 0, serviceError(400, "invalid reference SQL text")
			}
			size += len(v)
		case []byte:
			size += len(v)
		default:
			return 0, fmt.Errorf("unsupported reference SQL argument type %T", arg)
		}
	}
	if p.bytes+size > maxReferencePlanBytes {
		return 0, serviceError(400, "reference authorization plan exceeds byte bound")
	}
	p.bytes += size
	p.queries = append(p.queries, rhiza.QueryRequest{SQL: q, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	return len(p.queries) - 1, nil
}

func (p *referenceAuthorizationPlan) execute(ctx context.Context, engine referenceQueryBatch) ([]UserActionDecision, error) {
	if engine == nil {
		return nil, serviceError(503, "official reference batch backend is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.pep != nil {
		if err := requireActivePEP(*p.pep, time.Now()); err != nil {
			return nil, err
		}
	}
	// The plan is immutable request data, not a lease/read handle. Evaluate
	// agreement time at this operation, with one timestamp across every chunk.
	// Clone before binding so callers cannot race by sharing prepared hints.
	queries := append([]rhiza.QueryRequest(nil), p.queries...)
	for i := range queries {
		queries[i].Args = append([]any(nil), queries[i].Args...)
	}
	at := time.Now().UTC().Format(agreementTimeLayout)
	for _, chunk := range p.chunks {
		queries[chunk.index].Args[0] = at
	}
	// No loop of independent Query calls, local fallback, slot/generation equality
	// proof, or automatic retry. Snapshot/admission belong to the official engine.
	results, err := engine.QueryBatch(ctx, queries)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if len(results) != len(p.queries) {
		return nil, serviceError(503, "incomplete reference authorization batch")
	}
	for _, result := range results {
		if err := referenceCheckDeadlines(result, time.Now()); err != nil {
			return nil, err
		}
	}
	for _, guard := range p.guards {
		rows, err := referenceRows(results[guard.index])
		if err != nil {
			return nil, err
		}
		if guard.kind == "catalog" {
			var canonical strings.Builder
			if len(rows) == 0 {
				return nil, serviceError(403, "prepared reference catalog changed")
			}
			for i, row := range rows {
				payload, ok := row["payload"].(string)
				if !ok || !utf8.ValidString(payload) || !referenceIndex(row["ordinal"], i) || canonical.Len()+len(payload) > maxReferencePlanBytes {
					return nil, serviceError(503, "malformed reference catalog result")
				}
				canonical.WriteString(payload)
			}
			if digestBytes([]byte(canonical.String())) != guard.canonicalDigest {
				return nil, serviceError(403, "prepared reference catalog content changed")
			}
		} else if guard.kind == "candidates" {
			ids := make([]string, 0, len(rows))
			for _, row := range rows {
				ids = append(ids, rowString(row, "resource_id"))
			}
			if !slices.Equal(ids, guard.candidateIDs) {
				return nil, serviceError(503, "prepared reference candidates changed")
			}
		} else if len(rows) != 1 || !referenceOne(rows[0]["valid"]) {
			return nil, serviceError(403, "prepared reference "+guard.kind+" changed")
		}
	}
	out := make([]UserActionDecision, 0, p.count)
	for _, chunk := range p.chunks {
		rows, err := referenceRows(results[chunk.index])
		if err != nil {
			return nil, err
		}
		if len(rows) != chunk.count {
			return nil, serviceError(503, "incomplete reference authorization decisions")
		}
		for i, row := range rows {
			index, ok := row["idx"]
			if !ok || !referenceIndex(index, i) {
				return nil, serviceError(503, "unordered reference authorization decisions")
			}
			for _, key := range []string{"allowed", "rbac_allowed", "trusted_application", "application_allowed"} {
				v, ok := row[key]
				if !ok || !referenceBoolean(v) {
					return nil, serviceError(503, "malformed reference authorization decision")
				}
			}
			out = append(out, UserActionDecision{Allowed: rowInt(row, "allowed") == 1, RBACAllowed: rowInt(row, "rbac_allowed") == 1, TrustedApplication: rowInt(row, "trusted_application") == 1, ApplicationAllowed: rowInt(row, "application_allowed") == 1})
		}
	}
	if p.pep != nil {
		if err := requireActivePEP(*p.pep, time.Now()); err != nil {
			return nil, err
		}
	}
	for _, result := range results {
		if err := referenceCheckDeadlines(result, time.Now()); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func referenceOne(v any) bool { return referenceIndex(v, 1) }
func referenceIndex(v any, want int) bool {
	switch n := v.(type) {
	case int64:
		return n == int64(want)
	case float64:
		return n == float64(want)
	default:
		return false
	}
}
func referenceBoolean(v any) bool {
	switch n := v.(type) {
	case int64:
		return n == 0 || n == 1
	case float64:
		return n == 0 || n == 1
	default:
		return false
	}
}
func referenceRows(r rhiza.QueryResponse) ([]map[string]any, error) {
	seen := map[string]bool{}
	for _, c := range r.Columns {
		if c == "" || !utf8.ValidString(c) || seen[c] {
			return nil, serviceError(503, "malformed reference result columns")
		}
		seen[c] = true
	}
	rows := make([]map[string]any, 0, len(r.Rows))
	for _, values := range r.Rows {
		if len(values) != len(r.Columns) {
			return nil, serviceError(503, "malformed reference result row")
		}
		row := make(map[string]any, len(values))
		for i, v := range values {
			row[r.Columns[i]] = v
		}
		rows = append(rows, row)
	}
	return rows, nil
}
