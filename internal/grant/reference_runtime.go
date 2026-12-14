package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
)

type referenceEngine interface {
	sqlEngine
	referenceQueryBatch
}
type referenceReadKey struct{}

// Only the audited static-master raw empty check/filter callsite sets this.
// An arbitrary callback with missing dynamic reads must still fail closed.
type referenceEmptyRawKey struct{}
type referenceReadPlan struct {
	queries        []rhiza.QueryRequest
	results        []rhiza.QueryResponse
	sqlBytes, args int
	at             string
	expires        []time.Time
	err            error
}

func referenceScope(ctx context.Context) *referenceReadPlan {
	v, _ := ctx.Value(referenceReadKey{}).(*referenceReadPlan)
	return v
}

// These are request preparation observations, not an admission/fence handle.
// Return is permitted only when ALL observed domain reads match one official
// final guarded QueryBatch snapshot. Dependent branch inputs are rechecked too.
func (p *referenceReadPlan) observe(q rhiza.QueryRequest, r rhiza.QueryResponse) error {
	if len(p.queries) >= 64 || p.sqlBytes+len(q.SQL) > 256<<10 || p.args+len(q.Args) > 999 {
		return serviceError(503, "reference decision exceeds official batch bounds")
	}
	p.sqlBytes += len(q.SQL)
	p.args += len(q.Args)
	for i, column := range r.Columns {
		if column == "reference_valid_until" {
			for _, row := range r.Rows {
				if len(row) != len(r.Columns) {
					return serviceError(503, "malformed reference validity result")
				}
				if row[i] == nil {
					continue
				}
				text, ok := row[i].(string)
				if !ok {
					return serviceError(503, "invalid reference agreement deadline")
				}
				expires, err := time.Parse(agreementTimeLayout, text)
				if err != nil {
					return serviceError(503, "invalid reference agreement deadline")
				}
				p.expires = append(p.expires, expires)
			}
		}
	}
	q.Args = append([]any(nil), q.Args...)
	for i, v := range q.Args {
		if b, ok := v.([]byte); ok {
			q.Args[i] = append(b[:0:0], b...)
		}
	}
	p.queries = append(p.queries, q)
	r.Columns = append(r.Columns[:0:0], r.Columns...)
	if r.Rows != nil {
		copied := make([][]any, len(r.Rows))
		for i, row := range r.Rows {
			if row == nil {
				continue
			}
			copied[i] = append([]any{}, row...)
			for j, v := range copied[i] {
				if b, ok := v.([]byte); ok {
					copied[i][j] = append(b[:0:0], b...)
				}
			}
		}
		r.Rows = copied
	}
	p.results = append(p.results, r)
	return nil
}
func referenceAuthorizationRead[T any](ctx context.Context, s *Service, read func(context.Context) (T, error)) (T, error) {
	var zero T
	if referenceScope(ctx) != nil {
		return read(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	p := &referenceReadPlan{at: time.Now().UTC().Format(agreementTimeLayout)}
	prepared, err := read(context.WithValue(ctx, referenceReadKey{}, p))
	if err != nil {
		return zero, err
	}
	if p.err != nil {
		return zero, p.err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if len(p.queries) == 0 {
		if permitted, _ := ctx.Value(referenceEmptyRawKey{}).(bool); !permitted {
			return zero, serviceError(503, "reference authorization has no final guarded SQL")
		}
		p.queries = []rhiza.QueryRequest{{SQL: "SELECT 1 AS valid", Consistency: rhiza.ConsistencyLinearizable}}
		p.results = []rhiza.QueryResponse{{Columns: []string{"valid"}, Rows: [][]any{{int64(1)}}}}
	}
	engine, ok := s.store.db.(referenceQueryBatch)
	if !ok {
		return zero, serviceError(503, "official reference batch is unavailable")
	}
	// Rebind ONLY our two domain-owned time arguments, never arbitrary SQL/args.
	// One fresh instant is shared by the final official snapshot operation.
	queries := append([]rhiza.QueryRequest(nil), p.queries...)
	at := time.Now().UTC().Format(agreementTimeLayout)
	for i := range queries {
		queries[i].Args = append([]any(nil), queries[i].Args...)
		if strings.HasPrefix(queries[i].SQL, referenceAuthzMarker) {
			queries[i].Args[0] = at
		}
		if strings.HasPrefix(queries[i].SQL, referenceLookupMarker) {
			queries[i].Args[6] = at
		}
	}
	final, err := engine.QueryBatch(ctx, queries)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if len(final) != len(p.results) {
		return zero, serviceError(503, "incomplete final reference read plan")
	}
	for i, r := range final {
		if !reflect.DeepEqual(r.Columns, p.results[i].Columns) || !reflect.DeepEqual(r.Rows, p.results[i].Rows) {
			return zero, serviceError(503, "reference authorization inputs changed")
		}
		if err := referenceCheckDeadlines(r, time.Now()); err != nil {
			return zero, err
		}
	}
	for _, expiry := range p.expires {
		if !time.Now().Before(expiry) {
			return zero, serviceError(403, "PEP expired during final reference read")
		}
	}
	return prepared, nil
}
func referenceArguments(args []any) ([]any, error) {
	for _, a := range args {
		switch v := a.(type) {
		case uint64:
			if v > math.MaxInt64 {
				return nil, fmt.Errorf("SQL unsigned argument exceeds int64")
			}
		case *uint64:
			if v != nil && *v > math.MaxInt64 {
				return nil, fmt.Errorf("SQL unsigned argument exceeds int64")
			}
		}
	}
	return sqlArgs(args), nil
}

// Packing is Grant domain SQL, not a Rhiza wire codec. One JSON array argument
// per existing <=90 tuple chunk preserves the same authorization predicates and
// keeps ALL chunks in the official aggregate999-argument snapshot budget.
func referenceUserActionQuery(checks []UserActionCheck, inactive bool, at string) (string, []any, error) {
	rows := make([][]any, len(checks))
	for i, c := range checks {
		rows[i] = []any{c.UserID, c.OrganizationID, c.ProviderID, c.ResourceType, c.ResourceID, c.ActionID, c.ApplicationID, inactive}
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return "", nil, err
	}
	query := `SELECT CAST(j.key AS INTEGER),json_extract(j.value,'$[0]'),json_extract(j.value,'$[1]'),json_extract(j.value,'$[2]'),json_extract(j.value,'$[3]'),json_extract(j.value,'$[4]'),json_extract(j.value,'$[5]'),json_extract(j.value,'$[6]'),?,json_extract(j.value,'$[7]') FROM json_each(?) j`
	q := strings.Replace(authorizationSQL, "VALUES {values}", query, 1)
	q = strings.Replace(q, "AS application_allowed", "AS application_allowed, "+referenceAgreementDeadline("req", "req.resource_id")+" AS reference_valid_until", 1)
	return referenceAuthzMarker + q, []any{at, string(data)}, nil
}

const referenceAuthzMarker = "/* grant-reference-authz-v1 */\n"
const referenceLookupMarker = "/* grant-reference-lookup-v1 */\n"

// A conservative deadline over active agreement-bearing candidate bindings for
// the exact org/provider/action/resource. It may fail closed when an alternative
// indefinite binding also allows; it never extends the authority lifetime.
func referenceAgreementDeadline(req, resource string) string {
	return `(SELECT MIN(da.ends_at) FROM valid_agreements da JOIN role_bindings drb ON drb.agreement_id=da.id
 JOIN role_actions dra ON dra.role_id=drb.role_id AND dra.action_id=` + req + `.action_id
 WHERE drb.state='active' AND drb.subject_organization_id=` + req + `.organization_id AND drb.provider_id=` + req + `.provider_id
 AND drb.resource_type=` + req + `.resource_type AND drb.resource_id=` + resource + `
 AND (da.starts_at IS NULL OR da.starts_at<=` + req + `.validation_time)
 AND da.ends_at>=` + req + `.validation_time)`
}
func referenceCheckDeadlines(r rhiza.QueryResponse, now time.Time) error {
	for i, column := range r.Columns {
		if column == "reference_valid_until" {
			for _, row := range r.Rows {
				if len(row) != len(r.Columns) {
					return serviceError(503, "malformed reference validity result")
				}
				if row[i] == nil {
					continue
				}
				text, ok := row[i].(string)
				if !ok {
					return serviceError(503, "invalid reference agreement deadline")
				}
				end, err := time.Parse(agreementTimeLayout, text)
				if err != nil || now.After(end) {
					return serviceError(503, "agreement expired during final reference read")
				}
			}
		}
	}
	return nil
}
