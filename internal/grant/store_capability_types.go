package grant

import "encoding/json"

type HttpCapabilityResource struct {
	ResourceType string                `json:"type"`
	ID           HttpResourceExtractor `json:"id"`
}
type HttpCapability struct {
	CapabilityID          string                        `json:"capabilityId"`
	Version               uint64                        `json:"version"`
	Enabled               bool                          `json:"enabled"`
	AccessMode            HttpCapabilityAccessMode      `json:"accessMode"`
	Method                string                        `json:"method"`
	PathTemplate          string                        `json:"pathTemplate"`
	ActionID              *string                       `json:"actionId"`
	Resource              *HttpCapabilityResource       `json:"resource"`
	Query                 HttpQueryPolicy               `json:"query"`
	Request               HttpRequestPolicy             `json:"request"`
	Response              HttpResponsePolicy            `json:"response"`
	ContractDigest        string                        `json:"contractDigest"`
	PathParameters        []HttpPathParameter           `json:"pathParameters,omitempty"`
	RecordScope           *HttpRecordScopePolicy        `json:"recordScope,omitempty"`
	Batch                 *HttpBatchPolicy              `json:"batch,omitempty"`
	ResponseAuthorization *HttpResponseAuthorization    `json:"responseAuthorization,omitempty"`
	OrganizationContext   string                        `json:"organizationContext,omitempty"`
	ResponseProjection    *HttpResponseProjectionPolicy `json:"responseProjection,omitempty"`
	DataConditions        *HttpDataConditionsPolicy     `json:"dataConditions,omitempty"`
}

type HttpDataConditionsPolicy struct {
	FilterParameter string                           `json:"filterParameter,omitempty"`
	AllowedFields   []string                         `json:"allowedFields,omitempty"`
	MaxFilterBytes  uint64                           `json:"maxFilterBytes"`
	MaxExpressions  uint64                           `json:"maxExpressions"`
	Rules           []HttpDataConditionRule          `json:"rules"`
	DenialResponse  *HttpDataConditionDenialResponse `json:"denialResponse,omitempty"`
	SortParameter   string                           `json:"sortParameter,omitempty"`
}

type HttpDataConditionRule struct {
	Field        string          `json:"field"`
	Operator     string          `json:"operator"`
	Source       string          `json:"source"`
	Value        json.RawMessage `json:"value,omitempty"`
	Parameter    string          `json:"parameter,omitempty"`
	DefaultValue json.RawMessage `json:"defaultValue,omitempty"`
	Format       string          `json:"format,omitempty"`
}

type HttpDataConditionDenialResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

type HttpResponseProjectionPolicy struct {
	RecordPointer      *string               `json:"recordPointer,omitempty"`
	ListItemsPointer   *string               `json:"listItemsPointer,omitempty"`
	Fields             []string              `json:"fields"`
	InternalScopeField string                `json:"internalScopeField,omitempty"`
	EnvelopeFields     []string              `json:"envelopeFields,omitempty"`
	QueryParameter     string                `json:"queryParameter,omitempty"`
	FieldVisibility    []HttpFieldVisibility `json:"fieldVisibility,omitempty"`
}

type HttpFieldVisibility struct {
	Field        string `json:"field"`
	PublicField  string `json:"publicField"`
	SubjectField string `json:"subjectField"`
}

type HttpResponseResource struct {
	Key           string                 `json:"key"`
	ActionID      string                 `json:"actionId"`
	ResourceType  string                 `json:"resourceType"`
	IDField       string                 `json:"idField"`
	IDFormat      string                 `json:"idFormat"`
	IdentityField string                 `json:"identityField"`
	IdentityValue string                 `json:"identityValue"`
	Relations     []HttpResponseRelation `json:"relations"`
}
type HttpResponseRelation struct {
	Field     string `json:"field"`
	TargetKey string `json:"targetKey"`
}
type HttpResponseAuthorization struct {
	RootKey        string `json:"rootKey"`
	RecordsPointer string `json:"recordsPointer"`
	ExpansionField string `json:"expansionField"`
	QueryParameter string `json:"queryParameter"`
	MaxDepth       uint64 `json:"maxDepth"`
	MaxRecords     uint64 `json:"maxRecords"`
}

type HttpBatchPolicy struct {
	Encoding             string              `json:"encoding"`
	RequestsPointer      string              `json:"requestsPointer"`
	MethodField          string              `json:"methodField"`
	URLField             string              `json:"urlField"`
	BodyField            string              `json:"bodyField"`
	HeadersField         string              `json:"headersField"`
	MaxOperations        uint64              `json:"maxOperations"`
	AllowedCapabilityIDs []string            `json:"allowedCapabilityIds"`
	Upserts              []HttpBatchUpsert   `json:"upserts,omitempty"`
	Multipart            *HttpBatchMultipart `json:"multipart,omitempty"`
}
type HttpBatchUpsert struct {
	Method             string `json:"method"`
	PathTemplate       string `json:"pathTemplate"`
	CreateCapabilityID string `json:"createCapabilityId"`
	UpdateCapabilityID string `json:"updateCapabilityId"`
	IDPointer          string `json:"idPointer"`
}
type HttpBatchMultipart struct {
	PayloadField      string   `json:"payloadField"`
	FileFieldPatterns []string `json:"fileFieldPatterns"`
}
type HttpRecordScopePolicy struct {
	Mutation            bool                  `json:"mutation,omitempty"`
	ContextParameters   []string              `json:"contextParameters,omitempty"`
	Transport           string                `json:"transport,omitempty"`
	ScopeHeader         string                `json:"scopeHeader,omitempty"`
	FilterParameter     string                `json:"filterParameter"`
	RowKey              string                `json:"rowKey"`
	Grammar             string                `json:"grammar"`
	MaxIDs              uint64                `json:"maxIds"`
	MaxFilterBytes      uint64                `json:"maxFilterBytes"`
	AllowedFields       []string              `json:"allowedFields"`
	SortParameter       string                `json:"sortParameter,omitempty"`
	Pagination          *HttpPaginationPolicy `json:"pagination,omitempty"`
	ProjectionParameter string                `json:"projectionParameter,omitempty"`
	ScopeParameter      string                `json:"scopeParameter,omitempty"`
	ScopeReference      string                `json:"scopeReference,omitempty"`
	TokenLength         uint64                `json:"tokenLength,omitempty"`
	TokenFormat         string                `json:"tokenFormat,omitempty"`
	MaxExpressions      uint64                `json:"maxExpressions,omitempty"`
	MaxEncodedURLBytes  uint64                `json:"maxEncodedURLBytes,omitempty"`
}
type HttpPaginationPolicy struct {
	PageParameter      string `json:"pageParameter,omitempty"`
	PageSizeParameter  string `json:"pageSizeParameter,omitempty"`
	SkipTotalParameter string `json:"skipTotalParameter,omitempty"`
}
type HttpPathParameter struct {
	Name     string `json:"name"`
	Format   string `json:"format"`
	MaxBytes uint64 `json:"maxBytes"`
}
type HttpQueryParameter struct {
	Name             string `json:"name"`
	Format           string `json:"format"`
	Required         bool   `json:"required"`
	MaxBytes         uint64 `json:"maxBytes,omitempty"`
	Repeated         bool   `json:"repeated,omitempty"`
	OmitFromUpstream bool   `json:"omitFromUpstream,omitempty"`
}
type HttpRequestPolicy struct {
	Body             HttpRequestBodyMode         `json:"body"`
	MaxBytes         uint64                      `json:"maxBytes"`
	ForwardHeaders   []string                    `json:"forwardHeaders"`
	Authorization    string                      `json:"authorization,omitempty"`
	ContentTypes     []string                    `json:"contentTypes,omitempty"`
	FieldConstraints *HttpFieldConstraintsPolicy `json:"fieldConstraints,omitempty"`
	ScopeBinding     *HttpScopeBindingPolicy     `json:"scopeBinding,omitempty"`
}

type HttpFieldConstraintsPolicy struct {
	AllowedFields  []string `json:"allowedFields"`
	RequiredFields []string `json:"requiredFields,omitempty"`
	Domain         string   `json:"domain,omitempty"`
}

type HttpScopeBindingPolicy struct {
	Source             string                           `json:"source"`
	Domain             string                           `json:"domain"`
	IdentityField      string                           `json:"identityField"`
	ParentField        string                           `json:"parentField"`
	PathVariable       string                           `json:"pathVariable,omitempty"`
	LookupPathTemplate string                           `json:"lookupPathTemplate,omitempty"`
	LookupQuery        string                           `json:"lookupQuery,omitempty"`
	MaxLookupBytes     uint64                           `json:"maxLookupBytes,omitempty"`
	Invariants         HttpScopeBindingInvariants       `json:"invariants"`
	DenialResponse     *HttpDataConditionDenialResponse `json:"denialResponse,omitempty"`
}

type HttpScopeBindingInvariants struct {
	ParentImmutableInDomain        bool `json:"parentImmutableInDomain"`
	ServerAssignedIdentityInDomain bool `json:"serverAssignedIdentityInDomain"`
	PEPOnlyUntrustedWriters        bool `json:"pepOnlyUntrustedWriters"`
}
type HttpResponsePolicy struct {
	MaxBytes       uint64             `json:"maxBytes"`
	ForwardHeaders []string           `json:"forwardHeaders"`
	Redirects      HttpRedirectPolicy `json:"redirects"`
	ErrorStatuses  []int              `json:"errorStatuses,omitempty"`
}
type StageHttpCapabilityGeneration struct {
	SchemaVersion            uint64                 `json:"schemaVersion"`
	Generation               uint64                 `json:"generation"`
	ExpectedLatestGeneration *uint64                `json:"expectedLatestGeneration"`
	Capabilities             []HttpCapability       `json:"capabilities"`
	ResponseResources        []HttpResponseResource `json:"responseResources,omitempty"`
	CatalogDigest            string                 `json:"catalogDigest"`
}
type StagedHttpCapabilityGeneration struct {
	Staged        bool   `json:"staged"`
	ProviderID    string `json:"providerId"`
	Generation    uint64 `json:"generation"`
	CatalogDigest string `json:"catalogDigest"`
	TotalCount    uint64 `json:"totalCount"`
	EnabledCount  uint64 `json:"enabledCount"`
	DisabledCount uint64 `json:"disabledCount"`
}
type ActivateHttpCapabilityGeneration struct {
	ExpectedGeneration    *uint64 `json:"expectedGeneration"`
	ExpectedCatalogDigest *string `json:"expectedCatalogDigest"`
	TargetGeneration      uint64  `json:"targetGeneration"`
	TargetCatalogDigest   string  `json:"targetCatalogDigest"`
}
type HttpCapabilityActivation struct {
	ProviderID          string  `json:"providerId"`
	ActivationReceiptID string  `json:"activationReceiptId"`
	ActivationSequence  uint64  `json:"activationSequence"`
	FromGeneration      *uint64 `json:"fromGeneration"`
	ToGeneration        uint64  `json:"toGeneration"`
	CatalogDigest       string  `json:"catalogDigest"`
	ActivatedAt         string  `json:"activatedAt"`
	ActivatedBy         string  `json:"activatedBy"`
}
type UpsertProviderPepClient struct {
	Lifecycle         ProviderPepClientLifecycle `json:"lifecycle"`
	ValidUntil        *string                    `json:"validUntil"`
	AuthorizationMode *string                    `json:"authorizationMode,omitempty"`
}
type ProviderPepClient struct {
	PepClientID       string  `json:"pepClientId"`
	ApplicationID     string  `json:"applicationId,omitempty"`
	ProviderID        string  `json:"providerId"`
	Lifecycle         string  `json:"lifecycle"`
	ValidUntil        *string `json:"validUntil"`
	CreatedAt         string  `json:"createdAt"`
	UpdatedAt         string  `json:"updatedAt"`
	AuthorizationMode string  `json:"authorizationMode"`
	PolicyRevision    int64   `json:"policyRevision"`
}
type ActiveHttpCapabilityCatalog struct {
	AuthorizationMode string                 `json:"authorizationMode,omitempty"`
	PEPPolicyRevision int64                  `json:"pepPolicyRevision,omitempty"`
	SchemaVersion     uint64                 `json:"schemaVersion"`
	ProviderID        string                 `json:"providerId"`
	PepClientID       string                 `json:"pepClientId"`
	Generation        uint64                 `json:"generation"`
	CatalogDigest     string                 `json:"catalogDigest"`
	Capabilities      []HttpCapability       `json:"capabilities"`
	ResponseResources []HttpResponseResource `json:"responseResources,omitempty"`
	IssuedAt          string                 `json:"issuedAt"`
	ExpiresAt         string                 `json:"expiresAt"`
}

// AdminHttpCapabilityCatalog is durable registry state, without a PEP lease.
type AdminHttpCapabilityCatalog struct {
	SchemaVersion         uint64                 `json:"schemaVersion"`
	ProviderID            string                 `json:"providerId"`
	Generation            uint64                 `json:"generation"`
	CatalogDigest         string                 `json:"catalogDigest"`
	ActivatedAt           string                 `json:"activatedAt"`
	ActivatedBy           string                 `json:"activatedBy"`
	CapabilityCount       int                    `json:"capabilityCount"`
	ResponseResourceCount int                    `json:"responseResourceCount"`
	Capabilities          []HttpCapability       `json:"capabilities"`
	ResponseResources     []HttpResponseResource `json:"responseResources,omitempty"`
}
type HttpCapabilityAccessMode = string
type HttpRequestBodyMode = string
type HttpRedirectPolicy = string
type ProviderPepClientLifecycle = string
type HttpResourceExtractor struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Format  string `json:"format,omitempty"`
	Pointer string `json:"pointer,omitempty"`
	Value   string `json:"value,omitempty"`
}
type HttpQueryPolicy struct {
	Mode       string               `json:"mode"`
	Parameters []HttpQueryParameter `json:"parameters,omitempty"`
}
