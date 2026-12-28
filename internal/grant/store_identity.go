package grant

import (
	"context"
	"fmt"
)

type ExternalIdentityMaterialization struct {
	Provider, ExternalUserID string
	Issuer, CollectionID     string
	Email                    *string
	DisplayName              string
	HasProfileName           bool
}
type OwnerBootstrapCommand struct {
	Identity       ExternalIdentityMaterialization
	OrganizationID string
	// ReservedUserID is server-selected for the preseeded bootstrap organization.
	ReservedUserID string
}
type OwnerBootstrapResult struct {
	UserID         string `json:"userId"`
	OrganizationID string `json:"organizationId"`
}

func (s *Store) GetUserWithConsistency(ctx context.Context, id string, c ReadConsistency) (User, error) {
	rows, e := s.Query(ctx, c, "SELECT * FROM users WHERE id=?", id)
	if e != nil {
		return User{}, e
	}
	if len(rows) == 0 {
		return User{}, fmt.Errorf("user not found: %s", id)
	}
	return decodeRow[User](rows[0])
}
func (s *Store) SetUserActive(ctx context.Context, id string, active bool) (User, error) {
	stmts := []Statement{}
	if !active {
		stmts = append(stmts, assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM organization_memberships own JOIN organizations o ON o.id=own.organization_id WHERE own.user_id=? AND own.status='active' AND own.membership_role='owner' AND o.inactivated_at IS NULL AND (SELECT COUNT(*) FROM organization_memberships m JOIN users u ON u.id=m.user_id WHERE m.organization_id=own.organization_id AND m.status='active' AND m.membership_role='owner' AND u.active=1)=1)", id))
	}
	stmts = append(stmts, Statement{SQL: "UPDATE users SET active=? WHERE id=?", Args: []any{active, id}, ExpectedRowsAffected: requireOne()})
	if e := lifecycleError(s.Transaction(ctx, stmts)); e != nil {
		return User{}, e
	}
	return s.GetUserWithConsistency(ctx, id, ReadStrong)
}
func (s *Store) ResolveExistingUserIdentityWithConsistency(ctx context.Context, p, id string, c ReadConsistency) (*User, error) {
	return s.resolveScopedIdentity(ctx, ExternalIdentityMaterialization{Provider: p, ExternalUserID: id}, c)
}
func (s *Store) resolveScopedIdentity(ctx context.Context, in ExternalIdentityMaterialization, c ReadConsistency) (*User, error) {
	defer TracePhase(ctx, "identity")()
	rows, e := s.Query(ctx, c, "SELECT u.* FROM users u JOIN user_identities i ON i.user_id=u.id WHERE i.provider=? AND i.issuer=? AND i.collection_id=? AND i.external_user_id=?", in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID)
	if e != nil {
		return nil, e
	}
	if len(rows) == 0 {
		return nil, nil
	}
	u, e := decodeRow[User](rows[0])
	return &u, e
}
func (s *Store) HasActiveOrganizationMembershipWithConsistency(ctx context.Context, user, org string, c ReadConsistency) (bool, error) {
	defer TracePhase(ctx, "membership")()
	rows, e := s.Query(ctx, c, "SELECT 1 FROM organization_memberships m JOIN users u ON u.id=m.user_id JOIN organizations o ON o.id=m.organization_id WHERE m.user_id=? AND m.organization_id=? AND m.status='active' AND u.active=1 AND o.inactivated_at IS NULL", user, org)
	return len(rows) > 0, e
}
func (s *Store) ListUserOrganizationsWithConsistency(ctx context.Context, user string, c ReadConsistency) ([]Organization, error) {
	defer TracePhase(ctx, "membership")()
	rows, e := s.Query(ctx, c, "SELECT o.*,p.party_id FROM organizations o JOIN organization_memberships m ON m.organization_id=o.id LEFT JOIN organization_party_links p ON p.organization_id=o.id AND p.relation_type='legal' WHERE m.user_id=? AND m.status='active' AND o.inactivated_at IS NULL ORDER BY o.name,o.id", user)
	if e != nil {
		return nil, e
	}
	return decodeRows[Organization](rows)
}

type identityScope struct{ provider, issuer, collection, subject string }

func (s *Store) EnsureExternalIdentity(ctx context.Context, in ExternalIdentityMaterialization) (User, error) {
	return s.ensureExternalIdentity(ctx, in, nil)
}

func (s *Store) ensureExternalIdentity(ctx context.Context, in ExternalIdentityMaterialization, refresh func(context.Context)) (User, error) {
	if in.Provider == "" || in.ExternalUserID == "" {
		return User{}, fmt.Errorf("external identity requires provider and subject")
	}
	// Serialize only this scoped identity on this Store. Each waiter re-reads
	// strongly and applies its own claims; SQL guards still arbitrate across voters.
	key := identityScope{in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID}
	done := make(chan struct{})
	for {
		prev, loaded := s.identityEnsures.LoadOrStore(key, done)
		if !loaded {
			break
		}
		select {
		case <-ctx.Done():
			return User{}, ctx.Err()
		case <-prev.(chan struct{}):
		}
	}
	defer func() { s.identityEnsures.Delete(key); close(done) }()
	// A committed change needs projection refresh even if its strong readback
	// fails. On uncertain execution reconcile without resubmitting the write.
	apply := func(stmts []Statement) error {
		r, err := s.Execute(ctx, requestID(), stmts...)
		if refresh != nil {
			if err != nil {
				s.markPartitionDirty("", true)
			} else if r.RowsAffected > 0 {
				refresh(ctx)
			}
		}
		return err
	}
	if u, e := s.resolveScopedIdentity(ctx, in, ReadStrong); e != nil {
		return User{}, e
	} else if u != nil {
		if !u.Active {
			return *u, nil
		}
		newDisplayName := u.DisplayName
		if in.HasProfileName {
			if trimmed := sanitizeProfileClaim(in.DisplayName, maxProfileNameBytes, false); trimmed != "" {
				newDisplayName = trimmed
			}
		} else if u.DisplayName == in.ExternalUserID && in.Email != nil {
			if trimmed := sanitizeProfileClaim(*in.Email, maxProfileEmailBytes, true); trimmed != "" {
				newDisplayName = trimmed
			}
		}
		newEmail := u.Email
		if in.Email != nil {
			if trimmed := sanitizeProfileClaim(*in.Email, maxProfileEmailBytes, true); trimmed != "" {
				newEmail = &trimmed
			}
		}
		if newDisplayName == u.DisplayName && ptrValue(newEmail) == ptrValue(u.Email) {
			return *u, nil
		}
		now := nowString()
		if err := apply([]Statement{
			{SQL: "UPDATE users SET email=?,display_name=? WHERE id=? AND active=1", Args: []any{newEmail, newDisplayName, u.ID}, ExpectedRowsAffected: requireOne()},
			{SQL: "UPDATE user_identities SET email_snapshot=?,display_name_snapshot=?,last_seen_at=?,updated_at=? WHERE provider=? AND issuer=? AND collection_id=? AND external_user_id=?", Args: []any{newEmail, newDisplayName, now, now, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID}, ExpectedRowsAffected: requireOne()},
		}); err != nil {
			if latest, readErr := s.resolveScopedIdentity(ctx, in, ReadStrong); readErr == nil && latest != nil && !latest.Active {
				return *latest, nil
			}
			return User{}, err
		}
		updated, err := s.resolveScopedIdentity(ctx, in, ReadStrong)
		if err != nil {
			return User{}, err
		}
		if updated == nil {
			return User{}, fmt.Errorf("ensured identity missing")
		}
		return *updated, nil
	}
	var initEmail *string
	if in.Email != nil {
		if sanitized := sanitizeProfileClaim(*in.Email, maxProfileEmailBytes, true); sanitized != "" {
			initEmail = &sanitized
		}
	}
	initName := sanitizeProfileClaim(in.DisplayName, maxProfileNameBytes, false)
	if initName == "" {
		if initEmail != nil {
			initName = *initEmail
		} else {
			initName = in.ExternalUserID
		}
	}
	id := requestID()
	now := nowString()
	err := apply([]Statement{
		{SQL: "INSERT INTO users(id,email,display_name,active,created_at) SELECT ?,?,?,1,? WHERE NOT EXISTS(SELECT 1 FROM user_identities WHERE provider=? AND issuer=? AND collection_id=? AND external_user_id=?)", Args: []any{id, initEmail, initName, now, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID}},
		{SQL: "INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,email_snapshot,display_name_snapshot,last_seen_at,created_at,updated_at) SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=?) AND NOT EXISTS(SELECT 1 FROM user_identities WHERE provider=? AND issuer=? AND collection_id=? AND external_user_id=?)", Args: []any{requestID(), id, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID, initEmail, initName, now, now, now, id, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID}},
	})
	if err != nil {
		return User{}, err
	}
	u, e := s.resolveScopedIdentity(ctx, in, ReadStrong)
	if e != nil {
		return User{}, e
	}
	if u == nil {
		return User{}, fmt.Errorf("ensured identity missing")
	}
	return *u, nil
}

type GoauthyIdentityLinkInput struct {
	ExistingUserID, Issuer, Subject, ExpectedEmail string
}

func (s *Store) EnrollActiveMember(ctx context.Context, org, user string) (OrganizationMembership, error) {
	now := nowString()
	q := Statement{SQL: "INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) SELECT ?,?,?,'member','active',?,? FROM users u JOIN organizations o ON o.id=? WHERE u.id=? AND u.active=1 AND o.inactivated_at IS NULL ON CONFLICT(organization_id,user_id) DO UPDATE SET status='active',updated_at=excluded.updated_at WHERE organization_memberships.membership_role='member' RETURNING *", Args: []any{requestID(), org, user, now, now, org, user}, ExpectedRowsAffected: requireOne()}
	row, e := s.ExecuteReturningRow(ctx, q, "SELECT * FROM organization_memberships WHERE organization_id=? AND user_id=?", org, user)
	if e != nil {
		return OrganizationMembership{}, e
	}
	return decodeRow[OrganizationMembership](row)
}

func (s *Store) BootstrapOwnerAtomic(ctx context.Context, c OwnerBootstrapCommand) (OwnerBootstrapResult, error) {
	var out OwnerBootstrapResult
	u, e := s.resolveScopedIdentity(ctx, c.Identity, ReadStrong)
	if e != nil {
		return out, e
	}
	id := requestID()
	if u != nil {
		id = u.ID
	}
	if c.ReservedUserID != "" {
		if u != nil && u.ID != c.ReservedUserID {
			return out, serviceError(409, "identity is already bound to another user")
		}
		id = c.ReservedUserID
	}
	now := nowString()
	in := c.Identity
	org := c.OrganizationID
	ss := []Statement{
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM organizations WHERE id=?) OR EXISTS(SELECT 1 FROM organizations WHERE id=? AND inactivated_at IS NULL)", org, org),
		assertion("SELECT 1 WHERE EXISTS(SELECT 1 FROM service_providers WHERE id='grant' AND active=1) AND EXISTS(SELECT 1 FROM roles WHERE id='role-system-bootstrap-owner')"),
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM user_identities WHERE provider=? AND issuer=? AND collection_id=? AND external_user_id=? AND user_id<>?)", in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID, id),
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM users WHERE id=?) OR EXISTS(SELECT 1 FROM users WHERE id=? AND active=1)", id, id),
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM organization_memberships WHERE organization_id=? AND user_id=? AND (membership_role<>'owner' OR status<>'active'))", org, id),
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM organization_memberships WHERE organization_id=? AND user_id<>? AND membership_role='owner')", org, id),
	}
	if c.ReservedUserID != "" {
		ss = append(ss, assertion("SELECT 1 FROM users WHERE id=? AND active=1", id), assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM user_identities WHERE user_id=? AND provider=? AND issuer=? AND collection_id=? AND external_user_id<>?)", id, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID))
	}
	ss = append(ss,
		Statement{SQL: "INSERT INTO users(id,email,display_name,active,created_at) VALUES(?,?,?,1,?) ON CONFLICT(id) DO NOTHING", Args: []any{id, in.Email, in.DisplayName, now}},
		Statement{SQL: "INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,email_snapshot,display_name_snapshot,last_seen_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(provider,issuer,collection_id,external_user_id) DO NOTHING", Args: []any{requestID(), id, in.Provider, in.Issuer, in.CollectionID, in.ExternalUserID, in.Email, in.DisplayName, now, now, now}},
		Statement{SQL: "INSERT INTO organizations(id,name,created_at,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING", Args: []any{org, org, now, now}},
		Statement{SQL: "INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES(?,?,?,'owner','active',?,?) ON CONFLICT(organization_id,user_id) DO NOTHING", Args: []any{requestID(), org, id, now, now}},
	)
	if e = s.Transaction(ctx, ss); e != nil {
		return out, capabilityWriteError(e)
	}
	return OwnerBootstrapResult{UserID: id, OrganizationID: org}, nil
}
