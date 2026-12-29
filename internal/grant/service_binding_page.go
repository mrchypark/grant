package grant

import (
	"context"
	"encoding/base64"
	"encoding/json"
)

type RoleBindingPage struct {
	Items      []RoleBinding `json:"items"`
	NextCursor string        `json:"nextCursor,omitempty"`
}

const BindingCursorMaxBytes = 1024

func (s *Service) ListRoleBindingsPageAuthorized(ctx context.Context, user, org string, c ReadConsistency, cursor string, limit int) (RoleBindingPage, error) {
	if err := s.requireOrganizationAction(ctx, user, org, org, "organization.permission.manage", "manage organization role bindings", c); err != nil {
		return RoleBindingPage{}, err
	}
	limit = normalizeReceiptLimit(limit)
	query := "SELECT * FROM role_bindings WHERE subject_organization_id=?"
	args := []any{org}
	if cursor != "" {
		var key []string
		raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil || json.Unmarshal(raw, &key) != nil || len(key) != 2 || key[0] == "" || key[1] == "" {
			return RoleBindingPage{}, serviceError(400, "invalid binding cursor")
		}
		query += " AND (created_at < ? OR (created_at = ? AND id > ?))"
		args = append(args, key[0], key[0], key[1])
	}
	query += " ORDER BY created_at DESC,id ASC LIMIT ?"
	items, err := serviceRows[RoleBinding](ctx, s, c, query, append(args, limit+1)...)
	if err != nil {
		return RoleBindingPage{}, err
	}
	page := RoleBindingPage{Items: items}
	if len(items) > limit {
		last := items[limit-1]
		raw, err := json.Marshal([2]string{last.CreatedAt, last.ID})
		if err != nil {
			return RoleBindingPage{}, err
		}
		page.NextCursor = base64.RawURLEncoding.EncodeToString(raw)
		if len(page.NextCursor) > BindingCursorMaxBytes {
			return RoleBindingPage{}, serviceError(500, "binding cursor exceeds query limit")
		}
		page.Items = items[:limit]
	}
	return page, nil
}
