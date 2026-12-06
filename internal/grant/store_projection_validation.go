package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

func (p *HttpResponseProjectionPolicy) UnmarshalJSON(data []byte) error {
	type plain HttpResponseProjectionPolicy
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	if err := decodeContractPatch(data, (*plain)(p), "recordPointer", "listItemsPointer", "fields", "internalScopeField", "envelopeFields", "queryParameter", "fieldVisibility"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if _, present := fields["fieldVisibility"]; present && len(p.FieldVisibility) == 0 {
		return fmt.Errorf("fieldVisibility must be nonempty when present")
	}
	return nil
}

func (p *HttpFieldVisibility) UnmarshalJSON(data []byte) error {
	type plain HttpFieldVisibility
	return decodeStrictCapabilityPolicy(data, (*plain)(p))
}

func (p *HttpRecordScopePolicy) UnmarshalJSON(data []byte) error {
	type plain HttpRecordScopePolicy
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
	nativeFields := []string{"scopeParameter", "scopeReference", "tokenLength", "tokenFormat", "maxExpressions", "maxEncodedURLBytes"}
	hasNativeField := false
	for name := range fields {
		for _, native := range nativeFields {
			hasNativeField = hasNativeField || strings.EqualFold(name, native)
		}
	}
	if decoded.Transport == "native-query-membership" || decoded.Transport == "pep-mutation" || hasNativeField {
		if decoded.Transport != "native-query-membership" && decoded.Transport != "pep-mutation" {
			return fmt.Errorf("native membership fields require native-query-membership transport")
		}
		if decoded.Transport == "pep-mutation" {
			for name := range fields {
				for _, readOnly := range []string{"scopeParameter", "scopeReference", "maxExpressions", "maxEncodedURLBytes"} {
					if strings.EqualFold(name, readOnly) {
						return fmt.Errorf("native READ fields are not allowed on pep-mutation")
					}
				}
			}
		}
		if err := rejectDuplicateJSONKeys(data); err != nil {
			return err
		}
		for name, value := range fields {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return fmt.Errorf("recordScope.%s cannot be null", name)
			}
		}
		if err := decodeContractPatch(data, &decoded); err != nil {
			return err
		}
	}
	*p = HttpRecordScopePolicy(decoded)
	return nil
}

func validateNativeQueryMembership(c HttpCapability) error {
	p := c.RecordScope
	if p.Grammar != "fexpr" || p.ScopeHeader != "" || p.Mutation || len(p.ContextParameters) != 0 || c.Method != "GET" || c.Request.Body != "none" || c.Request.Authorization != "service-token" || c.Batch != nil || c.ResponseAuthorization != nil || c.ResponseProjection == nil || !fieldIdentifier(p.ScopeParameter) || !nativeScopeReference(p.ScopeReference, p.ScopeParameter) || p.TokenLength == 0 || p.TokenLength > 256 || p.TokenFormat != "lowerAsciiAlnum" || p.MaxExpressions < 2 || p.MaxEncodedURLBytes == 0 {
		return fmt.Errorf("invalid native-query-membership policy")
	}
	for _, q := range c.Query.Parameters {
		if strings.EqualFold(q.Name, p.ScopeParameter) {
			return fmt.Errorf("native membership carrier must not be a public query parameter")
		}
	}
	roles := []string{p.FilterParameter, p.SortParameter, p.ProjectionParameter, c.ResponseProjection.QueryParameter}
	if p.Pagination != nil {
		roles = append(roles, p.Pagination.PageParameter, p.Pagination.PageSizeParameter, p.Pagination.SkipTotalParameter)
	}
	for _, name := range roles {
		if strings.EqualFold(name, p.ScopeParameter) {
			return fmt.Errorf("native membership carrier must not collide with a query role")
		}
	}
	return nil
}

func nativeScopeReference(reference, parameter string) bool {
	if len(reference) == 0 || len(reference) > 256 {
		return false
	}
	return strings.HasSuffix(reference, "."+parameter) && projectionFieldPath(strings.TrimPrefix(reference, "@"))
}

func nativeMembershipToken(id string, width uint64) bool {
	if uint64(len(id)) != width || width == 0 || width > 256 {
		return false
	}
	for _, b := range []byte(id) {
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') {
			return false
		}
	}
	return true
}

func projectionFieldPath(path string) bool {
	for _, part := range strings.Split(path, ".") {
		if !fieldIdentifier(part) {
			return false
		}
	}
	return true
}

func validateResponseProjectionPolicy(c HttpCapability) error {
	p := c.ResponseProjection
	if p == nil {
		return nil
	}
	mutationProjection := (c.Method == "POST" || c.Method == "PATCH") && c.Request.Body == "json" && c.Request.FieldConstraints != nil
	if c.AccessMode != "authorized" || (!mutationProjection && (c.Method != "GET" || c.Request.Body != "none")) || c.Request.Authorization != "service-token" || c.Resource == nil || c.Batch != nil || c.ResponseAuthorization != nil || (p.RecordPointer == nil) == (p.ListItemsPointer == nil) || len(p.Fields) == 0 {
		return fmt.Errorf("invalid response projection policy")
	}
	if len(p.FieldVisibility) > 64 || len(p.FieldVisibility) > 0 && (c.Method != "GET" || c.Request.Body != "none") {
		return fmt.Errorf("fieldVisibility requires bounded readonly projection")
	}
	lastVisibility := ""
	for _, v := range p.FieldVisibility {
		for _, path := range []string{v.Field, v.PublicField, v.SubjectField} {
			if len(path) > 512 || strings.Count(path, ".") >= 16 || !projectionFieldPath(path) {
				return fmt.Errorf("invalid fieldVisibility path")
			}
		}
		if v.Field <= lastVisibility {
			return fmt.Errorf("fieldVisibility targets must be sorted unique")
		}
		lastVisibility = v.Field
		found := false
		for _, allowed := range p.Fields {
			found = found || allowed == v.Field
			if allowed != v.Field && (strings.HasPrefix(v.Field, allowed+".") || strings.HasPrefix(allowed, v.Field+".")) {
				return fmt.Errorf("fieldVisibility target overlaps another projected field")
			}
		}
		if !found {
			return fmt.Errorf("fieldVisibility target must be explicitly projected")
		}
	}
	if mutationProjection && (p.RecordPointer == nil || *p.RecordPointer != "" || p.ListItemsPointer != nil || len(p.EnvelopeFields) != 0) {
		return fmt.Errorf("mutation success projection must select one root record")
	}
	if p.RecordPointer != nil {
		if *p.RecordPointer != "" || len(p.EnvelopeFields) != 0 {
			return fmt.Errorf("record projection must select the root without an envelope")
		}
	} else {
		items := strings.TrimPrefix(*p.ListItemsPointer, "/")
		if !strings.HasPrefix(*p.ListItemsPointer, "/") || !fieldIdentifier(items) || len(p.EnvelopeFields) == 0 {
			return fmt.Errorf("list projection must select one top-level array and declare its envelope")
		}
		previous, found := "", false
		for _, name := range p.EnvelopeFields {
			if !fieldIdentifier(name) || name <= previous {
				return fmt.Errorf("projection envelopeFields must be sorted unique root fields")
			}
			previous, found = name, found || name == items
		}
		if !found {
			return fmt.Errorf("projection envelope must include the selected items member")
		}
	}
	previous := ""
	for _, field := range p.Fields {
		if !projectionFieldPath(field) || field <= previous {
			return fmt.Errorf("projection fields must be sorted unique ordinary field paths")
		}
		previous = field
	}
	if p.InternalScopeField != "" && !fieldIdentifier(p.InternalScopeField) {
		return fmt.Errorf("projection internalScopeField must be a root field")
	}
	queryParameter := p.QueryParameter
	if c.RecordScope != nil {
		if mutationProjection && c.RecordScope.Transport == "pep-mutation" {
			if p.InternalScopeField != "" && p.InternalScopeField != c.RecordScope.RowKey {
				return fmt.Errorf("mutation projection selector must match its bound parent")
			}
		} else if c.RecordScope.Transport != "native-query-membership" || p.InternalScopeField != c.RecordScope.RowKey {
			return fmt.Errorf("scoped projection requires native membership and its exact rowKey")
		}
		if queryParameter != "" && c.RecordScope.ProjectionParameter != "" && queryParameter != c.RecordScope.ProjectionParameter {
			return fmt.Errorf("conflicting projection query parameters")
		}
		if queryParameter == "" {
			queryParameter = c.RecordScope.ProjectionParameter
		}
	} else if p.InternalScopeField != "" && c.Resource.ID.Kind != "pathSegment" {
		return fmt.Errorf("unscoped internalScopeField requires a pathSegment resource")
	}
	if queryParameter != "" {
		if !fieldIdentifier(queryParameter) {
			return fmt.Errorf("invalid projection query parameter")
		}
		found := false
		for _, q := range c.Query.Parameters {
			if q.Name == queryParameter {
				found = c.Query.Mode == "exact" && q.Format == "text" && !q.Required && !q.Repeated && q.MaxBytes > 0 && q.MaxBytes <= 4096
			}
		}
		if !found {
			return fmt.Errorf("projection query parameter must be explicitly declared optional bounded text")
		}
	}
	return nil
}
