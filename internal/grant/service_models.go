package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
)

type CreateApplicationInput struct {
	ID              string             `json:"id"`
	Slug            string             `json:"slug"`
	Name            string             `json:"name"`
	Description     *string            `json:"description"`
	ApplicationType ApplicationType    `json:"applicationType"`
	AppType         ApplicationAppType `json:"appType"`
	Active          bool               `json:"active"`
	RedirectURI     *string            `json:"redirectUri"`
}

type ApplicationRead struct {
	Application Application `json:"application"`
	RedirectURI *string     `json:"redirectUri"`
}

type UpsertGroupInput struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
}

type UpsertAgreementInput struct {
	ID                    string          `json:"id"`
	AgreementType         AgreementType   `json:"agreementType"`
	GrantorOrganizationID string          `json:"grantorOrganizationId"`
	GranteeOrganizationID string          `json:"granteeOrganizationId"`
	Status                AgreementStatus `json:"status"`
	Title                 string          `json:"title"`
	ReferenceNo           *string         `json:"referenceNo"`
	StartsAt              *string         `json:"startsAt"`
	EndsAt                *string         `json:"endsAt"`
}

type CreateApplicationGrantInput struct {
	ID            string   `json:"id"`
	UserID        string   `json:"userId"`
	ApplicationID string   `json:"applicationId"`
	ActionIDs     []string `json:"actionIds"`
}

type CreateRoleInput struct {
	ID          string  `json:"id"`
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
}

type CreateRoleBindingInput struct {
	ID                    string                 `json:"id"`
	SubjectType           RoleBindingSubjectType `json:"subjectType"`
	SubjectID             string                 `json:"subjectId"`
	SubjectOrganizationID string                 `json:"subjectOrganizationId"`
	ProviderID            string                 `json:"providerId"`
	ResourceType          string                 `json:"resourceType"`
	ResourceID            string                 `json:"resourceId"`
	RoleID                string                 `json:"roleId"`
	AgreementID           *string                `json:"agreementId"`
	State                 RoleBindingState       `json:"state"`
}

type AuthorizationSubject struct {
	SubjectType    string `json:"subjectType"`
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
}

type AuthorizationResource struct {
	ProviderID   string `json:"providerId"`
	ResourceType string `json:"resourceType"`
	ID           string `json:"id"`
}

// UnmarshalJSON accepts both canonical Go JSON keys ("providerId", "resourceType", "id")
// and Grant HTTP/gRPC wire JSON keys ("provider", "type", "id"), rejecting unknown
// fields or conflicting alias values.
func (r *AuthorizationResource) UnmarshalJSON(data []byte) error {
	var raw struct {
		ProviderID   *string `json:"providerId"`
		Provider     *string `json:"provider"`
		ResourceType *string `json:"resourceType"`
		Type         *string `json:"type"`
		ID           string  `json:"id"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	if raw.ProviderID != nil && raw.Provider != nil && *raw.ProviderID != *raw.Provider {
		return fmt.Errorf("conflicting providerId and provider values")
	}
	if raw.ResourceType != nil && raw.Type != nil && *raw.ResourceType != *raw.Type {
		return fmt.Errorf("conflicting resourceType and type values")
	}
	var providerID, resourceType string
	if raw.ProviderID != nil {
		providerID = *raw.ProviderID
	} else if raw.Provider != nil {
		providerID = *raw.Provider
	}
	if raw.ResourceType != nil {
		resourceType = *raw.ResourceType
	} else if raw.Type != nil {
		resourceType = *raw.Type
	}
	*r = AuthorizationResource{
		ProviderID:   providerID,
		ResourceType: resourceType,
		ID:           raw.ID,
	}
	return nil
}

type AuthorizationCheck struct {
	Subject  AuthorizationSubject  `json:"subject"`
	Action   string                `json:"action"`
	Resource AuthorizationResource `json:"resource"`
}

type ApplicationAuthorizationCheck struct {
	Action   string                `json:"action"`
	Resource AuthorizationResource `json:"resource"`
}

type AuthorizationDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

type HttpCapabilityCredentialEvidence struct {
	Subject  string `json:"subject"`
	Audience string `json:"audience"`
}

type HttpCapabilityResourceEvidence struct {
	Kind           string  `json:"kind"`
	Name           *string `json:"name,omitempty"`
	CanonicalValue string  `json:"canonicalValue"`
}

type HttpCapabilityDecisionInput struct {
	WireVersion              uint64                           `json:"wireVersion,omitempty"`
	PEPPolicyRevision        int64                            `json:"pepPolicyRevision,omitempty"`
	ProviderID               string                           `json:"providerId"`
	PEPClientID              string                           `json:"pepClientId"`
	CatalogGeneration        uint64                           `json:"catalogGeneration"`
	CatalogDigest            string                           `json:"catalogDigest"`
	CapabilityID             string                           `json:"capabilityId"`
	CapabilityVersion        uint64                           `json:"capabilityVersion"`
	ContractDigest           string                           `json:"contractDigest"`
	Method                   string                           `json:"method"`
	CanonicalPath            string                           `json:"canonicalPath"`
	CanonicalQuery           string                           `json:"canonicalQuery"`
	CanonicalQueryDigest     string                           `json:"canonicalQueryDigest"`
	ForwardedHeaderDigest    string                           `json:"forwardedHeaderDigest"`
	BodyDigest               string                           `json:"bodyDigest"`
	BodyLength               uint64                           `json:"bodyLength"`
	ProviderCredentialDigest string                           `json:"providerCredentialDigest"`
	ProviderCredential       HttpCapabilityCredentialEvidence `json:"providerCredential,omitempty"`
	ResourceEvidence         HttpCapabilityResourceEvidence   `json:"resourceEvidence"`
	ResourceType             string                           `json:"resourceType"`
	ResourceID               string                           `json:"resourceId"`
	RequestBinding           string                           `json:"requestBinding"`
	BatchChildren            []HttpBatchChild                 `json:"batchChildren,omitempty"`
	BatchDigest              string                           `json:"batchDigest,omitempty"`
	ResponseDigest           string                           `json:"responseDigest,omitempty"`
	ResponseLength           uint64                           `json:"responseLength,omitempty"`
	ResponseReferencesDigest string                           `json:"responseReferencesDigest,omitempty"`
	ResponseReferences       []HttpResponseReference          `json:"responseReferences,omitempty"`
}

type HttpResponseReference struct {
	ResourceKey   string  `json:"resourceKey"`
	ID            string  `json:"id"`
	ParentIndex   *uint64 `json:"parentIndex,omitempty"`
	RelationField string  `json:"relationField,omitempty"`
}

// Child bodies represent semantic JSON extracted by the trusted PEP. Their
// digest is not a claim about the provider's synthesized internal HTTP bytes.
type HttpBatchChild struct {
	Index                 uint64                         `json:"index"`
	OriginalMethod        string                         `json:"originalMethod"`
	OriginalPath          string                         `json:"originalPath"`
	UpsertID              string                         `json:"upsertId,omitempty"`
	CapabilityID          string                         `json:"capabilityId"`
	CapabilityVersion     uint64                         `json:"capabilityVersion"`
	ContractDigest        string                         `json:"contractDigest"`
	Method                string                         `json:"method"`
	CanonicalPath         string                         `json:"canonicalPath"`
	CanonicalQuery        string                         `json:"canonicalQuery"`
	CanonicalQueryDigest  string                         `json:"canonicalQueryDigest"`
	ForwardedHeaderDigest string                         `json:"forwardedHeaderDigest"`
	BodyDigest            string                         `json:"bodyDigest"`
	BodyLength            uint64                         `json:"bodyLength"`
	ResourceEvidence      HttpCapabilityResourceEvidence `json:"resourceEvidence"`
	ResourceType          string                         `json:"resourceType"`
	ResourceID            string                         `json:"resourceId"`
}

type HttpCapabilityDecision struct {
	WireVersion              uint64           `json:"wireVersion,omitempty"`
	PEPPolicyRevision        int64            `json:"pepPolicyRevision,omitempty"`
	Allowed                  bool             `json:"allowed"`
	Reason                   string           `json:"reason"`
	ProviderID               string           `json:"providerId"`
	PEPClientID              string           `json:"pepClientId"`
	CatalogGeneration        uint64           `json:"catalogGeneration"`
	CatalogDigest            string           `json:"catalogDigest"`
	CapabilityID             string           `json:"capabilityId"`
	CapabilityVersion        uint64           `json:"capabilityVersion"`
	ContractDigest           string           `json:"contractDigest"`
	ActionID                 string           `json:"actionId"`
	ResourceType             string           `json:"resourceType"`
	ResourceID               string           `json:"resourceId"`
	Method                   string           `json:"method"`
	CanonicalPath            string           `json:"canonicalPath"`
	CanonicalQueryDigest     string           `json:"canonicalQueryDigest"`
	ForwardedHeaderDigest    string           `json:"forwardedHeaderDigest"`
	BodyDigest               string           `json:"bodyDigest"`
	BodyLength               uint64           `json:"bodyLength"`
	ProviderCredentialDigest string           `json:"providerCredentialDigest"`
	ProviderSubject          string           `json:"providerSubject"`
	ProviderAudience         string           `json:"providerAudience"`
	RequestBinding           string           `json:"requestBinding"`
	PrincipalDigest          string           `json:"principalDigest"`
	IssuedAt                 string           `json:"issuedAt"`
	ExpiresAt                string           `json:"expiresAt"`
	RecordScope              *HttpRecordScope `json:"recordScope,omitempty"`
	BatchDigest              string           `json:"batchDigest,omitempty"`
	ResponseDigest           string           `json:"responseDigest,omitempty"`
	ResponseLength           uint64           `json:"responseLength,omitempty"`
	ResponseReferencesDigest string           `json:"responseReferencesDigest,omitempty"`
}
type HttpRecordScope struct {
	IDs              []string `json:"ids"`
	ContainerAllowed bool     `json:"containerAllowed,omitempty"`
	Overflow         bool     `json:"overflow,omitempty"`
}

type BackupInfo struct {
	Name         string  `json:"name"`
	LastModified int64   `json:"lastModified"`
	Size         *uint64 `json:"size"`
	Storage      string  `json:"storage"`
}

type CurrentUserView struct {
	Issuer               string         `json:"issuer,omitempty"`
	CollectionID         string         `json:"collectionId,omitempty"`
	Provider             string         `json:"provider"`
	ExternalUserID       string         `json:"externalUserId"`
	User                 User           `json:"user"`
	Organizations        []Organization `json:"organizations"`
	ActiveOrganizationID *string        `json:"activeOrganizationId"`
}

type EnsuredUserView struct {
	UserID string `json:"userId"`
}

type UserActionCheck struct {
	UserID, OrganizationID, ProviderID, ResourceType, ResourceID, ActionID string
	ApplicationID                                                          *string
	Consistency                                                            ReadConsistency
}
type UserActionDecision struct {
	Allowed, RBACAllowed, TrustedApplication bool
	ApplicationAllowed                       bool `json:"-"`
}
type AuthenticatedPrincipal struct{ UserID, OrganizationID string }
type ExternalIdentity struct {
	Provider, ExternalUserID, ClientID string
	Issuer, CollectionID               string
	Email                              *string
	DisplayName                        string
	Active                             bool
	// ClientID retains its legacy application meaning. These are verified token claims.
	TokenClientID, TokenAudience string
	// ActorID holds the RFC 8693 act.sub claim identifying the calling service/PEP.
	ActorID string
	// UserInfoVerified records same-sub UserInfo success, not a human-user classification.
	UserInfoVerified bool
}
