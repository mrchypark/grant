package grant

import (
	"context"
)

type CreatePartyInput struct {
	ID         string `json:"id"`
	BusinessNo string `json:"businessNo"`
	LegalName  string `json:"legalName"`
	Active     *bool  `json:"active,omitempty"`
}

type PatchPartyInput struct {
	BusinessNo *string `json:"businessNo,omitempty"`
	LegalName  *string `json:"legalName,omitempty"`
	Active     *bool   `json:"active,omitempty"`
}

type UpsertOrganizationPartyLinkInput struct {
	PartyID string `json:"partyId"`
}

const (
	maxPartyIDBytes         = 128
	maxPartyBusinessNoBytes = 64
	maxPartyLegalNameBytes  = 255
)

func validOrganizationPartyRelationType(t string) bool {
	return enumValue(t,
		OrganizationPartyRelationTypeLegal,
		OrganizationPartyRelationTypeBilling,
		OrganizationPartyRelationTypeContract,
		OrganizationPartyRelationTypeOwner,
	)
}

func validateBoundedField(name, raw string, maxBytes uint64) (string, error) {
	v, err := required(name, raw)
	if err != nil {
		return "", err
	}
	if boundedUTF8(v, maxBytes) != nil {
		return "", serviceError(400, name+" exceeds maximum length")
	}
	return v, nil
}

func (s *Service) ListPartiesAdmin(ctx context.Context, c ReadConsistency) ([]Party, error) {
	return serviceRows[Party](ctx, s, c, "SELECT * FROM parties ORDER BY legal_name,id")
}

func (s *Service) GetPartyAdmin(ctx context.Context, id string, c ReadConsistency) (Party, error) {
	id, err := validateBoundedField("partyId", id, maxPartyIDBytes)
	if err != nil {
		return Party{}, err
	}
	return serviceRow[Party](ctx, s, c, "SELECT * FROM parties WHERE id=?", id)
}

func (s *Service) CreatePartyAdmin(ctx context.Context, in CreatePartyInput) (Party, error) {
	id, err := validateBoundedField("id", in.ID, maxPartyIDBytes)
	if err != nil {
		return Party{}, err
	}
	businessNo, err := validateBoundedField("businessNo", in.BusinessNo, maxPartyBusinessNoBytes)
	if err != nil {
		return Party{}, err
	}
	legalName, err := validateBoundedField("legalName", in.LegalName, maxPartyLegalNameBytes)
	if err != nil {
		return Party{}, err
	}
	active := true
	if in.Active != nil {
		active = *in.Active
	}
	existing, err := s.store.Query(ctx, ReadStrong, "SELECT id FROM parties WHERE id=? OR business_no=? LIMIT 1", id, businessNo)
	if err != nil {
		return Party{}, err
	}
	if len(existing) > 0 {
		return Party{}, serviceError(409, "party id or businessNo already exists")
	}
	now := nowString()
	err = lifecycleError(s.store.Transaction(ctx, []Statement{
		assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM parties WHERE id=? OR business_no=?)", id, businessNo),
		{SQL: "INSERT INTO parties(id,business_no,legal_name,active,created_at,updated_at) VALUES(?,?,?,?,?,?)", Args: []any{id, businessNo, legalName, active, now, now}, ExpectedRowsAffected: requireOne()},
	}))
	if err != nil {
		return Party{}, err
	}
	return Party{ID: id, BusinessNo: businessNo, LegalName: legalName, Active: active}, nil
}

func (s *Service) PatchPartyAdmin(ctx context.Context, id string, in PatchPartyInput) (Party, error) {
	id, err := validateBoundedField("partyId", id, maxPartyIDBytes)
	if err != nil {
		return Party{}, err
	}
	if in.BusinessNo == nil && in.LegalName == nil && in.Active == nil {
		return Party{}, serviceError(400, "at least one mutable party field is required")
	}
	if _, err := serviceRow[Party](ctx, s, ReadStrong, "SELECT * FROM parties WHERE id=?", id); err != nil {
		return Party{}, err
	}
	var keys []string
	var values []any
	var extraGuards []Statement
	if in.BusinessNo != nil {
		v, err := validateBoundedField("businessNo", *in.BusinessNo, maxPartyBusinessNoBytes)
		if err != nil {
			return Party{}, err
		}
		dup, err := s.store.Query(ctx, ReadStrong, "SELECT id FROM parties WHERE business_no=? AND id<>? LIMIT 1", v, id)
		if err != nil {
			return Party{}, err
		}
		if len(dup) > 0 {
			return Party{}, serviceError(409, "party businessNo already exists")
		}
		keys = append(keys, "business_no=?")
		values = append(values, v)
		extraGuards = append(extraGuards, assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM parties WHERE business_no=? AND id<>?)", v, id))
	}
	if in.LegalName != nil {
		v, err := validateBoundedField("legalName", *in.LegalName, maxPartyLegalNameBytes)
		if err != nil {
			return Party{}, err
		}
		keys = append(keys, "legal_name=?")
		values = append(values, v)
	}
	if in.Active != nil {
		if !*in.Active {
			linked, err := s.store.Query(ctx, ReadStrong,
				"SELECT l.organization_id FROM organization_party_links l JOIN organizations o ON o.id=l.organization_id WHERE l.party_id=? AND o.inactivated_at IS NULL LIMIT 1", id)
			if err != nil {
				return Party{}, err
			}
			if len(linked) > 0 {
				return Party{}, serviceError(409, "remove active organization party links before deactivating party")
			}
			extraGuards = append(extraGuards, assertion(
				"SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM organization_party_links l JOIN organizations o ON o.id=l.organization_id WHERE l.party_id=? AND o.inactivated_at IS NULL)", id))
		}
		keys = append(keys, "active=?")
		values = append(values, *in.Active)
	}
	if err := s.patchColumns(ctx, "parties", "id=?", keys, values, []any{id}, extraGuards...); err != nil {
		return Party{}, err
	}
	return serviceRow[Party](ctx, s, ReadStrong, "SELECT * FROM parties WHERE id=?", id)
}

func (s *Service) ListOrganizationPartyLinksAuthorized(ctx context.Context, user, org string, c ReadConsistency) ([]OrganizationPartyLink, error) {
	if err := s.requireOrganizationAction(ctx, user, org, org, "organization.profile.read", "read organization party links", c); err != nil {
		return nil, err
	}
	return serviceRows[OrganizationPartyLink](ctx, s, c,
		"SELECT organization_id,party_id,relation_type FROM organization_party_links WHERE organization_id=? ORDER BY relation_type,party_id", org)
}

func (s *Service) UpsertOrganizationPartyLinkAdmin(ctx context.Context, org, relationType, partyID string) (OrganizationPartyLink, error) {
	org, err := required("organizationId", org)
	if err != nil {
		return OrganizationPartyLink{}, err
	}
	if !validOrganizationPartyRelationType(relationType) {
		return OrganizationPartyLink{}, serviceError(400, "invalid organization party relation type")
	}
	partyID, err = validateBoundedField("partyId", partyID, maxPartyIDBytes)
	if err != nil {
		return OrganizationPartyLink{}, err
	}
	o, err := serviceRow[Organization](ctx, s, ReadStrong, "SELECT * FROM organizations WHERE id=?", org)
	if err != nil {
		return OrganizationPartyLink{}, err
	}
	if o.InactivatedAt != nil {
		return OrganizationPartyLink{}, serviceError(409, "organization is inactive")
	}
	p, err := serviceRow[Party](ctx, s, ReadStrong, "SELECT * FROM parties WHERE id=?", partyID)
	if err != nil {
		return OrganizationPartyLink{}, err
	}
	if !p.Active {
		return OrganizationPartyLink{}, serviceError(409, "party is inactive")
	}
	now := nowString()
	err = lifecycleError(s.store.Transaction(ctx, []Statement{
		assertion("SELECT 1 FROM organizations WHERE id=? AND inactivated_at IS NULL", org),
		assertion("SELECT 1 FROM parties WHERE id=? AND active=1", partyID),
		{SQL: "DELETE FROM organization_party_links WHERE organization_id=? AND relation_type=?", Args: []any{org, relationType}},
		{SQL: "INSERT INTO organization_party_links(organization_id,party_id,relation_type,created_at,updated_at) VALUES(?,?,?,?,?)", Args: []any{org, partyID, relationType, now, now}, ExpectedRowsAffected: requireOne()},
	}))
	if err != nil {
		return OrganizationPartyLink{}, err
	}
	return OrganizationPartyLink{
		OrganizationID: org,
		PartyID:        partyID,
		RelationType:   relationType,
	}, nil
}

func (s *Service) DeleteOrganizationPartyLinkAdmin(ctx context.Context, org, relationType string) error {
	org, err := required("organizationId", org)
	if err != nil {
		return err
	}
	if !validOrganizationPartyRelationType(relationType) {
		return serviceError(400, "invalid organization party relation type")
	}
	if _, err := serviceRow[OrganizationPartyLink](ctx, s, ReadStrong,
		"SELECT organization_id,party_id,relation_type FROM organization_party_links WHERE organization_id=? AND relation_type=?", org, relationType); err != nil {
		return err
	}
	return lifecycleError(s.store.Transaction(ctx, []Statement{
		{SQL: "DELETE FROM organization_party_links WHERE organization_id=? AND relation_type=?", Args: []any{org, relationType}, ExpectedRowsAffected: requireOne()},
	}))
}
