// Package pdp exposes Grant's lightweight, in-process authorization decision
// engine backed by a single-provider Rhiza partition projection.
//
// Go services can embed this package directly without running a separate
// grant-partition-learner sidecar, cluster consensus, WAL, or object storage.
// Authorization decisions evaluate locally against the synced SQLite
// projection without contacting the voter. Only local reads are supported.
// Revocations take effect when installed; freshness limits bound how long
// the PDP can use a disconnected view. Unused consensus and
// object-store packages in the Grant module are dead-code-eliminated by the Go
// linker when importing only pkg/pdp.
package pdp

import (
	"net/http"

	internalgrant "github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/rhiza/pkg/network"
	partition "github.com/mrchypark/rhiza/pkg/partitionclient"
)

// Core learner, PDP, and JWT verifier types.
type (
	Config             = internalgrant.PartitionLearnerConfig
	GuardedConfig      = internalgrant.GuardedPartitionLearnerConfig
	Learner            = internalgrant.PartitionLearner
	PDPConfig          = internalgrant.PartitionPDPConfig
	PDP                = internalgrant.PartitionPDP
	JWTConfig          = internalgrant.JWTConfig
	JWKSVerifier       = internalgrant.JWKSVerifier
	ExternalIdentity   = internalgrant.ExternalIdentity
	CheckRequest       = internalgrant.ProjectionCheckRequest
	ProjectedCatalog   = internalgrant.ProjectedHTTPCatalog
	ProjectedPEPClient = internalgrant.ProjectedPEPClient
	Error              = internalgrant.Error

	// Capability & batch decision types.
	AuthorizationResource     = internalgrant.AuthorizationResource
	ApplicationCheck          = internalgrant.ApplicationAuthorizationCheck
	AuthorizationDecision     = internalgrant.AuthorizationDecision
	UserBatchCheckResult      = internalgrant.UserBatchCheckResult
	ActiveHTTPCatalog         = internalgrant.ActiveHttpCapabilityCatalog
	ActiveGRPCCatalog         = internalgrant.ActiveGRPCCatalog
	HTTPCapability            = internalgrant.HttpCapability
	HTTPCapabilityResource    = internalgrant.HttpCapabilityResource
	HTTPResourceExtractor     = internalgrant.HttpResourceExtractor
	HTTPQueryPolicy           = internalgrant.HttpQueryPolicy
	HTTPQueryParameter        = internalgrant.HttpQueryParameter
	HTTPRequestPolicy         = internalgrant.HttpRequestPolicy
	HTTPResponsePolicy        = internalgrant.HttpResponsePolicy
	HTTPPathParameter         = internalgrant.HttpPathParameter
	HTTPRecordScopePolicy     = internalgrant.HttpRecordScopePolicy
	HTTPRecordScopeContainer  = internalgrant.HttpRecordScopeContainer
	HTTPRecordScopeEnvelope   = internalgrant.HttpRecordScopeEnvelope
	HTTPPaginationPolicy      = internalgrant.HttpPaginationPolicy
	ScopeSnapshot             = internalgrant.ScopeSnapshot
	HTTPBatchPolicy           = internalgrant.HttpBatchPolicy
	HTTPBatchUpsert           = internalgrant.HttpBatchUpsert
	HTTPBatchMultipart        = internalgrant.HttpBatchMultipart
	HTTPResponseAuthorization = internalgrant.HttpResponseAuthorization
	HTTPResponseResource      = internalgrant.HttpResponseResource
	HTTPResponseRelation      = internalgrant.HttpResponseRelation
	HTTPDecisionInput         = internalgrant.HttpCapabilityDecisionInput
	HTTPDecision              = internalgrant.HttpCapabilityDecision
	HTTPCredentialEvidence    = internalgrant.HttpCapabilityCredentialEvidence
	HTTPResourceEvidence      = internalgrant.HttpCapabilityResourceEvidence
	HTTPBatchChild            = internalgrant.HttpBatchChild
	HTTPResponseReference     = internalgrant.HttpResponseReference
	HTTPRecordScope           = internalgrant.HttpRecordScope
	GRPCCapability            = internalgrant.GRPCCapability
	GRPCCatalog               = internalgrant.GRPCCatalog
	GRPCCredentialEvidence    = internalgrant.GRPCCredentialEvidence
	GRPCDecisionInput         = internalgrant.GRPCCapabilityDecisionInput
	GRPCDecision              = internalgrant.GRPCCapabilityDecision

	// Re-exported Rhiza partition binding, guard, query, and status types.
	Binding       = partition.Binding
	GuardConfig   = partition.GuardConfig
	LearnerStatus = partition.LearnerStatus
	QueryResponse = network.QueryResponse
)

// Open creates a single-provider in-process partition learner connected to a
// Grant voter's /partition endpoint (using long-polling when LongPollWait > 0).
func Open(cfg Config) (*Learner, error) {
	return internalgrant.OpenPartitionLearner(cfg)
}

// OpenGuarded creates a single-provider in-process partition learner pinned to
// a Kubernetes Service and RhizaCluster via Rhiza's GuardedLearner.
func OpenGuarded(cfg GuardedConfig) (*Learner, error) {
	return internalgrant.OpenGuardedPartitionLearner(cfg)
}

// New constructs an in-process Policy Decision Point backed by
// learner and verifier.
func New(learner *Learner, verifier *JWKSVerifier, cfg PDPConfig) (*PDP, error) {
	return internalgrant.NewPartitionPDP(learner, verifier, cfg)
}

// NewJWKSVerifier validates cfg and creates a standalone RFC 7519 JWT verifier
// backed by a single JWKS endpoint (RS256, ES256, EdDSA).
func NewJWKSVerifier(cfg JWTConfig, client *http.Client) (*JWKSVerifier, error) {
	if err := internalgrant.ValidateJWTConfig(cfg); err != nil {
		return nil, err
	}
	return internalgrant.NewJWKSVerifier(cfg, client), nil
}

// ValidateJWTConfig validates a JWT/JWKS verifier configuration.
func ValidateJWTConfig(cfg JWTConfig) error {
	return internalgrant.ValidateJWTConfig(cfg)
}

// CredentialDigest returns Grant's canonical SHA-256 hex digest for a raw
// provider credential token used in HTTP/gRPC capability decision inputs.
func CredentialDigest(credential string) string {
	return internalgrant.CredentialDigest(credential)
}

// ExposurePrincipalDigest returns Grant's canonical principal digest for an
// authenticated user/organization/application tuple.
func ExposurePrincipalDigest(userID, organizationID, applicationID string) string {
	return internalgrant.ExposurePrincipalDigest(userID, organizationID, applicationID)
}

// ErrorStatus extracts the HTTP status code associated with a Grant PDP error,
// returning 500 for unclassified errors.
func ErrorStatus(err error) int {
	return internalgrant.ErrorStatus(err)
}
