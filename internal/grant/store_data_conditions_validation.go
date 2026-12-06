package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

func (p *HttpDataConditionsPolicy) UnmarshalJSON(data []byte) error {
	type plain HttpDataConditionsPolicy
	return decodeStrictCapabilityPolicy(data, (*plain)(p))
}

func (p *HttpDataConditionRule) UnmarshalJSON(data []byte) error {
	type plain HttpDataConditionRule
	var decoded plain
	if err := decodeStrictCapabilityPolicy(data, &decoded); err != nil {
		return err
	}
	var err error
	decoded.Value, err = canonicalMetadataRaw(decoded.Value)
	if err != nil {
		return err
	}
	decoded.DefaultValue, err = canonicalMetadataRaw(decoded.DefaultValue)
	if err != nil {
		return err
	}
	*p = HttpDataConditionRule(decoded)
	return nil
}

func (p *HttpDataConditionDenialResponse) UnmarshalJSON(data []byte) error {
	type plain HttpDataConditionDenialResponse
	var decoded plain
	if err := decodeStrictCapabilityPolicy(data, &decoded); err != nil {
		return err
	}
	var err error
	decoded.Body, err = canonicalMetadataRaw(decoded.Body)
	if err != nil {
		return err
	}
	*p = HttpDataConditionDenialResponse(decoded)
	return nil
}

func validateDataConditionsPolicy(c HttpCapability) error {
	p := c.DataConditions
	if p == nil {
		return nil
	}
	if c.AccessMode != "authorized" || c.Method != "GET" || c.Request.Body != "none" || c.Request.Authorization != "service-token" || c.ResponseProjection == nil || c.Batch != nil || c.ResponseAuthorization != nil || p.MaxFilterBytes == 0 || p.MaxFilterBytes > 65536 || p.MaxExpressions == 0 || p.MaxExpressions > 200 || len(p.Rules) == 0 || uint64(len(p.Rules)) > p.MaxExpressions {
		return fmt.Errorf("invalid bounded dataConditions policy")
	}
	projectionParameter := c.ResponseProjection.QueryParameter
	sortParameter := p.SortParameter
	reserved := []string{p.FilterParameter, projectionParameter, sortParameter}
	if c.RecordScope != nil {
		s := c.RecordScope
		if s.Transport != "native-query-membership" || len(s.ContextParameters) != 0 || p.FilterParameter != s.FilterParameter || (len(p.AllowedFields) > 0 && !slices.Equal(p.AllowedFields, s.AllowedFields)) {
			return fmt.Errorf("scoped data criteria must reuse the native filter and exact client allowlist")
		}
		if sortParameter != "" && s.SortParameter != "" && sortParameter != s.SortParameter {
			return fmt.Errorf("conflicting data sort query parameters")
		}
		if sortParameter == "" {
			sortParameter = s.SortParameter
		}
		reserved = append(reserved, s.FilterParameter, s.SortParameter, s.ProjectionParameter, s.ScopeParameter)
		if projectionParameter == "" {
			projectionParameter = s.ProjectionParameter
		}
		if s.Pagination != nil {
			reserved = append(reserved, s.Pagination.PageParameter, s.Pagination.PageSizeParameter, s.Pagination.SkipTotalParameter)
		}
	} else if len(p.AllowedFields) == 0 {
		return fmt.Errorf("unscoped data criteria require a client field allowlist")
	}
	previous := ""
	for _, field := range p.AllowedFields {
		if !projectionFieldPath(field) || field <= previous {
			return fmt.Errorf("data client allowedFields must be sorted unique ordinary field paths")
		}
		previous = field
	}
	if (c.ResponseProjection.ListItemsPointer != nil && p.FilterParameter == "") || (p.FilterParameter != "" && !fieldIdentifier(p.FilterParameter)) || (p.FilterParameter != "" && strings.EqualFold(p.FilterParameter, projectionParameter)) {
		return fmt.Errorf("invalid data filter query role")
	}
	if sortParameter != "" && (!fieldIdentifier(sortParameter) || strings.EqualFold(sortParameter, p.FilterParameter) || strings.EqualFold(sortParameter, projectionParameter)) {
		return fmt.Errorf("invalid data sort query role")
	}
	querySources := map[string]bool{}
	for _, rule := range p.Rules {
		if !fieldIdentifier(rule.Field) || !enumValue(rule.Operator, "eq", "ne", "lt", "lte", "gt", "gte") {
			return fmt.Errorf("unsupported scalar data-condition field or operator")
		}
		switch rule.Source {
		case "literal":
			if len(rule.Value) == 0 || rule.Parameter != "" || len(rule.DefaultValue) != 0 || rule.Format != "" || !utf8.Valid(rule.Value) {
				return fmt.Errorf("literal data condition requires only a string or bool value")
			}
			var value any
			if err := json.Unmarshal(rule.Value, &value); err != nil {
				return fmt.Errorf("invalid literal data condition")
			}
			switch value.(type) {
			case string:
			case bool:
				if rule.Operator != "eq" && rule.Operator != "ne" {
					return fmt.Errorf("bool data conditions support eq/ne only")
				}
			default:
				return fmt.Errorf("data conditions support string/bool scalars only")
			}
		case "query":
			if !fieldIdentifier(rule.Parameter) || len(rule.Value) != 0 || rule.Format != "" {
				return fmt.Errorf("query data condition requires one explicit source parameter")
			}
			for _, role := range reserved {
				if strings.EqualFold(role, rule.Parameter) {
					return fmt.Errorf("data source parameter collides with another query role")
				}
			}
			if len(rule.DefaultValue) > 0 {
				var value string
				if !utf8.Valid(rule.DefaultValue) || json.Unmarshal(rule.DefaultValue, &value) != nil || bytes.Equal(bytes.TrimSpace(rule.DefaultValue), []byte("null")) {
					return fmt.Errorf("query data default must be a JSON string")
				}
			}
			querySources[rule.Parameter] = true
		case "requestTime":
			if !enumValue(rule.Format, "rfc3339Nano", "utcMillis") || len(rule.Value) != 0 || rule.Parameter != "" || len(rule.DefaultValue) != 0 {
				return fmt.Errorf("requestTime data condition requires one supported UTC string format")
			}
		default:
			return fmt.Errorf("unsupported data-condition source")
		}
	}
	foundFilter, foundSort := p.FilterParameter == "", sortParameter == ""
	for _, q := range c.Query.Parameters {
		switch {
		case q.OmitFromUpstream:
			// Routing hints have no data-selection role; validation is shared below.
		case q.Name == p.FilterParameter:
			foundFilter = c.Query.Mode == "exact" && q.Format == "text" && !q.Required && !q.Repeated && q.MaxBytes > 0 && q.MaxBytes <= 4096
		case q.Name == sortParameter:
			foundSort = c.Query.Mode == "exact" && q.Format == "text" && !q.Required && !q.Repeated && q.MaxBytes > 0 && q.MaxBytes <= 4096
		case querySources[q.Name]:
			if c.Query.Mode != "exact" || q.Format != "text" || q.Required || q.Repeated || q.MaxBytes == 0 || q.MaxBytes > 4096 {
				return fmt.Errorf("mapped data source must be optional bounded nonrepeated text")
			}
			delete(querySources, q.Name)
		case c.RecordScope == nil && q.Name != projectionParameter:
			if q.Required || q.Repeated || (q.Format != "uint" && q.Format != "bool") {
				return fmt.Errorf("unscoped data query lacks a declared filter/projection/source or bounded page role")
			}
		}
	}
	if !foundFilter || !foundSort || len(querySources) != 0 {
		return fmt.Errorf("data query roles must be explicitly declared")
	}
	if d := p.DenialResponse; d != nil {
		body := bytes.TrimSpace(d.Body)
		if (d.Status != 403 && d.Status != 404) || len(body) == 0 || len(d.Body) > 4096 || body[0] != '{' || !utf8.Valid(body) || rejectDuplicateJSONKeys(body) != nil {
			return fmt.Errorf("data denial must be a bounded constant JSON object with status 403/404")
		}
	}
	return nil
}
