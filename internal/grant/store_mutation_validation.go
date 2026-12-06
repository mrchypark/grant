package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

func decodeStrictCapabilityPolicy(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("policy must be valid UTF-8")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("policy member %s cannot be null", name)
		}
	}
	return decodeContractPatch(data, dst)
}

func (p *HttpRequestPolicy) UnmarshalJSON(data []byte) error {
	type plain HttpRequestPolicy
	var decoded plain
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name := range fields {
		if strings.EqualFold(name, "fieldConstraints") || strings.EqualFold(name, "scopeBinding") {
			if !utf8.Valid(data) {
				return fmt.Errorf("request policy must be valid UTF-8")
			}
			if err := rejectDuplicateJSONKeys(data); err != nil {
				return err
			}
			if err := decodeContractPatch(data, &decoded, "fieldConstraints", "scopeBinding"); err != nil {
				return err
			}
			break
		}
	}
	*p = HttpRequestPolicy(decoded)
	return nil
}

func (p *HttpFieldConstraintsPolicy) UnmarshalJSON(data []byte) error {
	type plain HttpFieldConstraintsPolicy
	return decodeStrictCapabilityPolicy(data, (*plain)(p))
}

func (p *HttpScopeBindingPolicy) UnmarshalJSON(data []byte) error {
	type plain HttpScopeBindingPolicy
	return decodeStrictCapabilityPolicy(data, (*plain)(p))
}

func (p *HttpScopeBindingInvariants) UnmarshalJSON(data []byte) error {
	type plain HttpScopeBindingInvariants
	return decodeStrictCapabilityPolicy(data, (*plain)(p))
}

func validateMutationMetadata(c HttpCapability) error {
	f, b := c.Request.FieldConstraints, c.Request.ScopeBinding
	if f == nil && b == nil {
		return nil
	}
	if f == nil || c.Batch != nil || c.ResponseAuthorization != nil || f.AllowedFields == nil || len(f.AllowedFields) > 128 || len(f.RequiredFields) > 128 || (f.Domain != "" && (!capabilityToken(f.Domain) || len(f.Domain) > 128)) {
		return fmt.Errorf("invalid mutation field constraints")
	}
	allowed := map[string]bool{}
	previous := ""
	for _, field := range f.AllowedFields {
		if !fieldIdentifier(field) || field <= previous {
			return fmt.Errorf("allowed mutation fields must be sorted unique root identifiers")
		}
		previous, allowed[field] = field, true
	}
	previous = ""
	for _, field := range f.RequiredFields {
		if !allowed[field] || field <= previous {
			return fmt.Errorf("required mutation fields must be a sorted unique subset")
		}
		previous = field
	}
	if c.Method == "GET" || c.Method == "HEAD" || c.Method == "OPTIONS" {
		return fmt.Errorf("field constraints require an unsafe method")
	}
	switch c.Request.Body {
	case "json":
		if c.Request.MaxBytes == 0 {
			return fmt.Errorf("mutation fields require bounded JSON")
		}
	case "none":
		if c.Request.MaxBytes != 0 || len(f.AllowedFields) != 0 || len(f.RequiredFields) != 0 {
			return fmt.Errorf("body-none field constraints must be empty")
		}
	default:
		return fmt.Errorf("field constraints require bounded JSON or empty body-none")
	}
	if b == nil {
		return nil
	}
	p := c.RecordScope
	if p == nil || p.Transport != "pep-mutation" || !p.Mutation || c.AccessMode != "authorized" || c.Request.Authorization != "service-token" || c.Query.Mode != "none" || !capabilityToken(b.Domain) || len(b.Domain) > 128 || f.Domain != b.Domain || !fieldIdentifier(b.IdentityField) || !fieldIdentifier(b.ParentField) || b.IdentityField == b.ParentField || p.RowKey != b.ParentField || !b.Invariants.ParentImmutableInDomain || !b.Invariants.ServerAssignedIdentityInDomain || !b.Invariants.PEPOnlyUntrustedWriters || allowed[b.IdentityField] {
		return fmt.Errorf("invalid parent-scope binding or normal-writer invariants")
	}
	if ((c.Method == "POST" || c.Method == "PATCH") && c.Request.Body != "json") || (c.Method == "DELETE" && c.Request.Body != "none") {
		return fmt.Errorf("scoped mutations require POST/PATCH JSON or DELETE body-none")
	}
	if d := b.DenialResponse; d != nil {
		body := bytes.TrimSpace(d.Body)
		if b.Source != "lookup" || d.Status != 404 || !slices.Contains(c.Response.ErrorStatuses, 404) || len(body) == 0 || len(d.Body) > 4096 || body[0] != '{' || !utf8.Valid(body) || rejectDuplicateJSONKeys(body) != nil {
			return fmt.Errorf("lookup denial must be a declared bounded constant JSON object with status 404")
		}
	}
	switch b.Source {
	case "body":
		parentRequired := false
		for _, field := range f.RequiredFields {
			parentRequired = parentRequired || field == b.ParentField
		}
		if c.Method != "POST" || !allowed[b.ParentField] || !parentRequired || b.PathVariable != "" || b.LookupPathTemplate != "" || b.LookupQuery != "" || b.MaxLookupBytes != 0 {
			return fmt.Errorf("body scope binding requires POST with its exact required parent")
		}
	case "lookup":
		if (c.Method != "PATCH" && c.Method != "DELETE") || allowed[b.ParentField] || !fieldIdentifier(b.PathVariable) || b.MaxLookupBytes == 0 || b.MaxLookupBytes > 1048576 || strings.ContainsAny(b.LookupPathTemplate, "?#%") {
			return fmt.Errorf("invalid immutable-parent lookup binding")
		}
		variables, err := pathVariables(b.LookupPathTemplate)
		if err != nil || len(variables) != 1 || variables[0] != b.PathVariable {
			return fmt.Errorf("lookup path must select exactly its declared path variable")
		}
		requestVariables, err := pathVariables(c.PathTemplate)
		found := false
		for _, variable := range requestVariables {
			found = found || variable == b.PathVariable
		}
		if err != nil || !found {
			return fmt.Errorf("lookup variable must exist in the mutation path")
		}
		query, err := url.ParseQuery(b.LookupQuery)
		if err != nil || query.Encode() != b.LookupQuery || strings.ContainsAny(b.LookupQuery, "{}") {
			return fmt.Errorf("lookupQuery must be fixed canonical query data")
		}
		for _, values := range query {
			if len(values) != 1 {
				return fmt.Errorf("lookupQuery must not repeat parameters")
			}
		}
	default:
		return fmt.Errorf("unsupported scope binding source")
	}
	return nil
}

func validateMutationDomainInventory(caps []HttpCapability) error {
	protected := map[string]bool{}
	for _, c := range caps {
		if c.Request.ScopeBinding != nil {
			protected[c.Request.ScopeBinding.Domain] = true
		}
	}
	if len(protected) == 0 {
		return nil
	}
	for _, c := range caps {
		if c.Method == "GET" || c.Method == "HEAD" || c.Method == "OPTIONS" {
			continue
		}
		f, b := c.Request.FieldConstraints, c.Request.ScopeBinding
		if f == nil || f.Domain == "" {
			return fmt.Errorf("opted catalog requires every unsafe capability's explicit fieldConstraints.domain")
		}
		if protected[f.Domain] && (b == nil || b.Domain != f.Domain) {
			return fmt.Errorf("unsafe route into a protected domain requires its matching scope binding")
		}
	}
	return nil
}

func mutationDomainInventoryAssertion(provider string, generation uint64) Statement {
	return assertion(`SELECT 1 FROM provider_http_capability_sets s WHERE provider_id=? AND generation=? AND (
 NOT EXISTS(SELECT 1 FROM json_each(s.canonical_json,'$.capabilities') b
  WHERE json_type(b.value,'$.request.scopeBinding')='object')
 OR NOT EXISTS(SELECT 1 FROM json_each(s.canonical_json,'$.capabilities') c
  WHERE c.value->>'method' NOT IN ('GET','HEAD','OPTIONS') AND (
   json_type(c.value,'$.request.fieldConstraints') IS NOT 'object'
   OR json_type(c.value,'$.request.fieldConstraints.domain') IS NOT 'text'
   OR c.value->>'$.request.fieldConstraints.domain'=''
   OR (json_type(c.value,'$.request.scopeBinding')='object' AND
    c.value->>'$.request.scopeBinding.domain' IS NOT c.value->>'$.request.fieldConstraints.domain')
   OR (EXISTS(SELECT 1 FROM json_each(s.canonical_json,'$.capabilities') b
     WHERE json_type(b.value,'$.request.scopeBinding')='object'
     AND b.value->>'$.request.scopeBinding.domain'=c.value->>'$.request.fieldConstraints.domain')
    AND json_type(c.value,'$.request.scopeBinding') IS NOT 'object')
  ))
 )`, provider, generation)
}
