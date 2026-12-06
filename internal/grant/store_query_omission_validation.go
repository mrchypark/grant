package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

func (p *HttpQueryParameter) UnmarshalJSON(data []byte) error {
	type plain HttpQueryParameter
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name := range fields {
		if strings.EqualFold(name, "omitFromUpstream") {
			return decodeStrictCapabilityPolicy(data, (*plain)(p))
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode((*plain)(p))
}

func validateOmittedQueryParameters(c HttpCapability) error {
	var reserved []string
	if c.Resource != nil && c.Resource.ID.Kind == "queryScalar" {
		reserved = append(reserved, c.Resource.ID.Name)
	}
	if s := c.RecordScope; s != nil {
		reserved = append(reserved, s.FilterParameter, s.SortParameter, s.ProjectionParameter, s.ScopeParameter)
		reserved = append(reserved, s.ContextParameters...)
		if s.Pagination != nil {
			reserved = append(reserved, s.Pagination.PageParameter, s.Pagination.PageSizeParameter, s.Pagination.SkipTotalParameter)
		}
	}
	if p := c.ResponseProjection; p != nil {
		reserved = append(reserved, p.QueryParameter)
	}
	if p := c.ResponseAuthorization; p != nil {
		reserved = append(reserved, p.QueryParameter)
	}
	if p := c.DataConditions; p != nil {
		reserved = append(reserved, p.FilterParameter, p.SortParameter)
		for _, r := range p.Rules {
			if r.Source == "query" {
				reserved = append(reserved, r.Parameter)
			}
		}
	}
	for _, q := range c.Query.Parameters {
		if !q.OmitFromUpstream {
			continue
		}
		if c.AccessMode != "authorized" || c.Method != "GET" || q.Required || q.Repeated {
			return fmt.Errorf("omitted query hint must be an optional nonrepeated authorized GET parameter")
		}
		for _, name := range reserved {
			if strings.EqualFold(name, q.Name) {
				return fmt.Errorf("omitted query hint collides with a selection role")
			}
		}
		for _, other := range c.Query.Parameters {
			if other.Name != q.Name && strings.EqualFold(other.Name, q.Name) {
				return fmt.Errorf("omitted query hint collides with a public parameter")
			}
		}
	}
	return nil
}
