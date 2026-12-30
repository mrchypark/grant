package grant

import (
	"context"
	"strings"
	"time"
)

// checkUserBatchPinned uses the existing IN-list path for a few action/type
// groups. For highly fragmented lists (e.g. 49-61 actions per 500 checks),
// drive the resource index from exact tuples instead of one query per group.
func (p *PartitionPDP) checkUserBatchPinned(ctx context.Context, userID, org string, checks []AuthorizationCheck, pin *slotPin) ([]bool, error) {
	const chunkSize = 240 // Four parameters per tuple plus eight fixed; stay below 999.
	// Reserve the VALUES path for batches that save at least an order of
	// magnitude in statement count. Small and homogeneous batches stay on IN.
	threshold := 10 * max(1, (len(checks)+chunkSize-1)/chunkSize)
	groups := make(map[[2]string]struct{})
	if len(checks) >= threshold {
		var last [2]string
		for _, c := range checks {
			key := [2]string{c.Action, c.Resource.ResourceType}
			if last == key {
				continue
			}
			last = key
			groups[key] = struct{}{}
			if len(groups) >= threshold {
				break
			}
		}
	}
	if len(groups) < threshold {
		return p.checkResourcesBatchPinned(ctx, userID, org, checks, pin)
	}

	// Project only the first occurrence of each tuple; many matching bindings
	// must not multiply the result set for duplicate input positions.
	first := make(map[[3]string]int, len(checks))
	positions := make([]int, len(checks))
	for i, c := range checks {
		key := [3]string{c.Action, c.Resource.ResourceType, c.Resource.ID}
		if _, ok := first[key]; !ok {
			first[key] = i
		}
		positions[i] = first[key]
	}

	now := time.Now().UTC()
	allowed := make([]bool, len(checks))
	provider := p.learner.ProviderID()
	for start := 0; start < len(checks); start += chunkSize {
		end := min(start+chunkSize, len(checks))
		args := make([]any, 0, 4*(end-start)+8)
		for i := start; i < end; i++ {
			if positions[i] != i {
				continue
			}
			c := checks[i]
			args = append(args, int64(i), c.Action, c.Resource.ResourceType, c.Resource.ID)
		}
		if len(args) == 0 {
			continue
		}
		tuples := strings.TrimSuffix(strings.Repeat("(?,?,?,?),", len(args)/4), ",")
		args = append(args, provider, org, userID, org, provider, org, userID, provider)
		res, err := p.learner.Query(ctx, "local",
			`WITH requested(pos, action, kind, id) AS (VALUES `+tuples+`)
    SELECT q.pos, rb.valid_from, rb.valid_until
    FROM requested q CROSS JOIN provider_authz_projection rb
    WHERE rb.entry_kind='role_binding' AND rb.partition_id=? AND rb.organization_id=?
      AND rb.resource_type=q.kind AND rb.resource_id=q.id AND rb.allow=1
      AND EXISTS (
        SELECT 1 FROM provider_authz_projection ra
        WHERE ra.partition_id=rb.partition_id AND ra.entry_kind='role_action'
          AND ra.action_id=q.action AND ra.application_id=rb.application_id AND ra.allow=1
      )
      AND (
        (rb.subject_type='user' AND rb.subject_id=?) OR
        (rb.subject_type='organization' AND rb.subject_id=?) OR
        (rb.subject_type='group' AND EXISTS (
          SELECT 1 FROM provider_authz_projection gm
          WHERE gm.entry_kind='group_membership' AND gm.partition_id=? AND gm.organization_id=?
            AND gm.subject_type=rb.subject_id AND gm.subject_id=? AND gm.allow=1
        ))
      )
      AND EXISTS (
        SELECT 1 FROM provider_authz_projection ps
        WHERE `+partitionProviderSQL+` AND ps.partition_id=? AND ps.allow=1
      )`, args...)
		if err != nil {
			return nil, serviceError(503, "unavailable: batch authorization projection query failed")
		}
		if err := pin.check(res.AppliedSlot); err != nil {
			return nil, err
		}
		for _, row := range res.Rows {
			i, ok := row[0].(int64)
			if !ok || i < int64(start) || i >= int64(end) {
				return nil, serviceError(503, "unavailable: invalid batch projection position")
			}
			if rowWindowValid(row[1], row[2], now) {
				allowed[i] = true
			}
		}
	}
	for i, pos := range positions {
		allowed[i] = allowed[pos]
	}
	return allowed, nil
}
