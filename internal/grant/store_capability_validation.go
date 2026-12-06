package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"strings"
)

// Decode at the model boundary as catalogs also enter through publishers and storage.
func (c *HttpCapability) UnmarshalJSON(data []byte) error {
	type plain HttpCapability
	d := json.NewDecoder(bytes.NewReader(data))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return fmt.Errorf("capability must be an object")
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name := key.(string)
		if seen[name] || (strings.EqualFold(name, "organizationContext") && name != "organizationContext") {
			return fmt.Errorf("duplicate or aliased capability field %s", name)
		}
		seen[name] = true
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return err
		}
		if name == "organizationContext" {
			var policy string
			if err = json.Unmarshal(raw, &policy); err != nil || (policy != "required" && policy != "optional" && policy != "resolved") {
				return fmt.Errorf("invalid organizationContext")
			}
		}
	}
	if _, err = d.Token(); err != nil {
		return err
	}
	if _, err = d.Token(); err != io.EOF {
		return fmt.Errorf("trailing capability data")
	}
	var decoded plain
	if err = decodeContractPatch(data, &decoded); err != nil {
		return err
	}
	if err = validateOrganizationContext(HttpCapability(decoded)); err != nil {
		return err
	}
	*c = HttpCapability(decoded)
	return nil
}

func validateOrganizationContext(c HttpCapability) error {
	if c.OrganizationContext != "" && c.OrganizationContext != "required" && c.OrganizationContext != "optional" && c.OrganizationContext != "resolved" {
		return fmt.Errorf("invalid organizationContext")
	}
	if c.OrganizationContext != "" && c.AccessMode != "authorized" {
		return fmt.Errorf("organizationContext requires authorized access")
	}
	if c.OrganizationContext == "optional" && (c.RecordScope != nil || c.ResponseAuthorization != nil) {
		return fmt.Errorf("optional organizationContext cannot use scoped or response authorization")
	}
	if c.OrganizationContext == "resolved" && (c.Batch != nil || c.ResponseAuthorization != nil || c.RecordScope != nil && c.RecordScope.Transport != "header-json") {
		return fmt.Errorf("resolved organization context requires single requests and bounded header scope")
	}
	return nil
}

func (h HttpQueryPolicy) MarshalJSON() ([]byte, error) {
	if h.Mode == "none" {
		return []byte(`{"mode":"none"}`), nil
	}
	return json.Marshal(struct {
		Mode       string               `json:"mode"`
		Parameters []HttpQueryParameter `json:"parameters"`
	}{h.Mode, h.Parameters})
}
func (h *HttpQueryPolicy) UnmarshalJSON(b []byte) error {
	var obj map[string]json.RawMessage
	if e := json.Unmarshal(b, &obj); e != nil {
		return e
	}
	if e := json.Unmarshal(obj["mode"], &h.Mode); e != nil {
		return e
	}
	if h.Mode == "none" {
		if len(obj) != 1 {
			return fmt.Errorf("none query policy contains unknown fields")
		}
		h.Parameters = nil
		return nil
	}
	if h.Mode != "exact" || len(obj) != 2 || obj["parameters"] == nil {
		return fmt.Errorf("invalid query policy")
	}
	d := json.NewDecoder(bytes.NewReader(obj["parameters"]))
	d.DisallowUnknownFields()
	return d.Decode(&h.Parameters)
}
func (h HttpResourceExtractor) MarshalJSON() ([]byte, error) {
	switch h.Kind {
	case "pathSegment", "queryScalar":
		return json.Marshal(struct {
			Kind   string `json:"kind"`
			Name   string `json:"name"`
			Format string `json:"format"`
		}{h.Kind, h.Name, h.Format})
	case "jsonPointer":
		return json.Marshal(struct {
			Kind    string `json:"kind"`
			Pointer string `json:"pointer"`
			Format  string `json:"format"`
		}{h.Kind, h.Pointer, h.Format})
	case "constant":
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}{h.Kind, h.Value})
	}
	return nil, fmt.Errorf("invalid extractor")
}
func (h *HttpResourceExtractor) UnmarshalJSON(b []byte) error {
	type plain HttpResourceExtractor
	var p plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(&p); e != nil {
		return e
	}
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	switch p.Kind {
	case "pathSegment", "queryScalar":
		if len(m) != 3 || m["name"] == nil || m["format"] == nil {
			return fmt.Errorf("invalid scalar extractor")
		}
	case "jsonPointer":
		if len(m) != 3 || m["pointer"] == nil || m["format"] == nil {
			return fmt.Errorf("invalid pointer extractor")
		}
	case "constant":
		if len(m) != 2 || m["value"] == nil {
			return fmt.Errorf("invalid constant extractor")
		}
	default:
		return fmt.Errorf("invalid extractor kind")
	}
	*h = HttpResourceExtractor(p)
	return nil
}
func HttpCapabilityContractDigest(c HttpCapability) (string, error) {
	v, e := canonicalJSON(c, "contractDigest")
	if e != nil {
		return "", e
	}
	return digestBytes([]byte(v)), nil
}

type canonicalGeneration struct {
	SchemaVersion     uint64                 `json:"schemaVersion"`
	ProviderID        string                 `json:"providerId"`
	Generation        uint64                 `json:"generation"`
	Capabilities      []HttpCapability       `json:"capabilities"`
	ResponseResources []HttpResponseResource `json:"responseResources,omitempty"`
}

func generationJSON(provider string, c StageHttpCapabilityGeneration) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	e := enc.Encode(canonicalGeneration{c.SchemaVersion, provider, c.Generation, c.Capabilities, c.ResponseResources})
	return strings.TrimSuffix(b.String(), "\n"), e
}
func HttpCapabilityCatalogDigest(provider string, c StageHttpCapabilityGeneration) (string, error) {
	b, e := generationJSON(provider, c)
	return digestBytes([]byte(b)), e
}
func capabilityToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune(".-_:/", c)) {
			return false
		}
	}
	return true
}
func capabilityFormat(s string) bool {
	switch s {
	case "pocketbaseId", "uuid", "xid", "slug", "asciiToken", "uint", "bool":
		return true
	}
	return false
}
func pathVariables(s string) ([]string, error) {
	if !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\\\r\n\t") {
		return nil, fmt.Errorf("invalid pathTemplate")
	}
	var v []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, "/")[1:] {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid path segment")
		}
		if strings.ContainsAny(part, "{}") {
			if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") || !capabilityToken(part[1:len(part)-1]) {
				return nil, fmt.Errorf("invalid variable")
			}
			name := part[1 : len(part)-1]
			if seen[name] {
				return nil, fmt.Errorf("duplicate path variable")
			}
			seen[name] = true
			v = append(v, name)
		}
	}
	return v, nil
}
func validateCapability(c HttpCapability) error {
	if err := validateOrganizationContext(c); err != nil {
		return err
	}
	if err := validateResponsePolicy(c); err != nil {
		return err
	}
	if err := validateBatchPolicy(c); err != nil {
		return err
	}
	previous := 0
	for _, status := range c.Response.ErrorStatuses {
		if (status != 304 && (status < 400 || status > 599)) || status <= previous {
			return fmt.Errorf("errorStatuses must be sorted unique 304 or 400..599")
		}
		previous = status
	}
	if !capabilityToken(c.CapabilityID) || c.Version == 0 || c.Method == "" {
		return fmt.Errorf("invalid capability identity")
	}
	for _, r := range c.Method {
		if r < 'A' || r > 'Z' {
			return fmt.Errorf("invalid method")
		}
	}
	vars, e := pathVariables(c.PathTemplate)
	if e != nil {
		return e
	}
	if c.RecordScope != nil {
		p := c.RecordScope
		maxIDs := uint64(199)
		switch p.Transport {
		case "":
			if p.Grammar != "fexpr" || p.ScopeHeader != "" {
				return fmt.Errorf("invalid recordScope expression transport")
			}
		case "header-json":
			if p.Grammar != "json" || p.ScopeHeader != "X-Authz-Scope" {
				return fmt.Errorf("invalid recordScope header transport")
			}
			maxIDs = 5000
		default:
			return fmt.Errorf("invalid recordScope transport")
		}
		if c.AccessMode != "authorized" || c.Resource == nil || c.Resource.ID.Kind != "constant" || !fieldIdentifier(p.RowKey) || p.MaxIDs == 0 || p.MaxIDs > maxIDs {
			return fmt.Errorf("invalid recordScope policy")
		}
		previous, rowKeyFound := "", false
		for _, field := range p.AllowedFields {
			if !fieldIdentifier(field) || field <= previous {
				return fmt.Errorf("invalid recordScope allowedFields")
			}
			rowKeyFound = rowKeyFound || field == p.RowKey
			previous = field
		}
		if !rowKeyFound {
			return fmt.Errorf("recordScope rowKey must be allowed")
		}
		if p.Mutation {
			jsonWrite := (c.Method == "POST" || c.Method == "PATCH") && c.Request.Body == "json" && c.Request.MaxBytes > 0
			emptyDelete := c.Method == "DELETE" && c.Request.Body == "none" && c.Request.MaxBytes == 0
			if p.Transport != "header-json" || (!jsonWrite && !emptyDelete) || c.Query.Mode != "none" || len(c.Query.Parameters) != 0 || len(p.ContextParameters) != 0 || p.FilterParameter != "" || p.MaxFilterBytes != 0 || p.SortParameter != "" || p.Pagination != nil || p.ProjectionParameter != "" || c.ResponseAuthorization != nil || len(p.AllowedFields) != 1 {
				return fmt.Errorf("invalid explicit mutation scope policy")
			}
		} else {
			if c.Method != "GET" || c.Request.Body != "none" || !fieldIdentifier(p.FilterParameter) || p.MaxFilterBytes == 0 || p.MaxFilterBytes > 65536 {
				return fmt.Errorf("invalid read recordScope policy")
			}
			filterFound, sortFound := false, p.SortParameter == ""
			if p.SortParameter != "" && (!fieldIdentifier(p.SortParameter) || p.SortParameter == p.FilterParameter) {
				return fmt.Errorf("invalid recordScope sortParameter")
			}
			roles := map[string]string{p.FilterParameter: "text"}
			if c.ResponseAuthorization != nil {
				roles[c.ResponseAuthorization.QueryParameter] = "text"
			}
			if p.SortParameter != "" {
				roles[p.SortParameter] = "text"
			}
			if p.Pagination != nil {
				for _, role := range []struct{ name, format string }{{p.Pagination.PageParameter, "uint"}, {p.Pagination.PageSizeParameter, "uint"}, {p.Pagination.SkipTotalParameter, "bool"}} {
					if role.name == "" {
						continue
					}
					if !fieldIdentifier(role.name) || roles[role.name] != "" {
						return fmt.Errorf("ambiguous pagination parameter")
					}
					roles[role.name] = role.format
				}
			}
			if p.ProjectionParameter != "" {
				if !fieldIdentifier(p.ProjectionParameter) || roles[p.ProjectionParameter] != "" {
					return fmt.Errorf("ambiguous projection parameter")
				}
				roles[p.ProjectionParameter] = "text"
			}
			lastContext := ""
			for _, name := range p.ContextParameters {
				if p.Transport != "header-json" || !fieldIdentifier(name) || name <= lastContext || roles[name] != "" {
					return fmt.Errorf("invalid recordScope context parameter")
				}
				lastContext = name
				for _, q := range c.Query.Parameters {
					if q.Name == name && !q.Repeated {
						roles[name] = q.Format
					}
				}
				if roles[name] == "" {
					return fmt.Errorf("undeclared recordScope context parameter")
				}
			}
			for _, parameter := range c.Query.Parameters {
				if parameter.Name == p.ProjectionParameter && parameter.Required {
					return fmt.Errorf("projection parameter must be optional")
				}
				if expected, ok := roles[parameter.Name]; !ok || parameter.Format != expected || parameter.Repeated {
					return fmt.Errorf("recordScope query lacks a safe declared role")
				}
				delete(roles, parameter.Name)
				if parameter.Name == p.FilterParameter {
					filterFound = parameter.Format == "text" && !parameter.Repeated && !parameter.Required
				}
				if parameter.Name == p.SortParameter {
					sortFound = parameter.Format == "text" && !parameter.Repeated && !parameter.Required
				}
			}
			if c.Query.Mode != "exact" || !filterFound || !sortFound || len(roles) != 0 {
				return fmt.Errorf("recordScope query policies are missing or ambiguous")
			}
		}
	}
	previousName := ""
	for _, p := range c.PathParameters {
		found := false
		for _, name := range vars {
			found = found || name == p.Name
		}
		if !found || p.Name <= previousName || p.Format != "utf8Segment" || p.MaxBytes == 0 || p.MaxBytes > 4096 {
			return fmt.Errorf("invalid path parameter policy")
		}
		previousName = p.Name
	}
	if c.Query.Mode == "exact" {
		if len(c.Query.Parameters) == 0 {
			return fmt.Errorf("empty exact query policy")
		}
		prev := ""
		for _, p := range c.Query.Parameters {
			if p.Name <= prev || !capabilityToken(p.Name) || (!capabilityFormat(p.Format) && p.Format != "text") || (p.Format == "text" && (p.MaxBytes == 0 || p.MaxBytes > 4096)) || (p.Format != "text" && p.MaxBytes != 0) {
				return fmt.Errorf("invalid query parameter")
			}
			prev = p.Name
		}
	} else if c.Query.Mode != "none" || len(c.Query.Parameters) != 0 {
		return fmt.Errorf("invalid query policy")
	}
	if (c.Request.Authorization != "" && c.Request.Authorization != "forward-user" && c.Request.Authorization != "service-token" && c.Request.Authorization != "trusted-identity") || ((c.Request.Authorization == "service-token" || c.Request.Authorization == "trusted-identity") && c.AccessMode != "authorized") {
		return fmt.Errorf("invalid request authorization policy")
	}
	if (c.Request.Body == "none" && c.Request.MaxBytes != 0) || (c.Request.Body != "none" && c.Request.MaxBytes == 0) || (c.Request.Body != "none" && c.Request.Body != "json" && c.Request.Body != "opaque" && c.Request.Body != "multipart") || c.Response.MaxBytes == 0 || c.Response.Redirects != "deny" {
		return fmt.Errorf("invalid body/response policy")
	}
	priorType := ""
	for _, contentType := range c.Request.ContentTypes {
		mediaType, params, err := mime.ParseMediaType(contentType)
		if err != nil || mediaType != contentType || len(params) != 0 || contentType <= priorType || (c.Request.Body == "multipart" && contentType != "multipart/form-data") {
			return fmt.Errorf("invalid request contentTypes")
		}
		priorType = contentType
	}
	if ((c.Request.Body == "opaque" || c.Request.Body == "multipart") && len(c.Request.ContentTypes) == 0) || (c.Request.Body == "none" && len(c.Request.ContentTypes) != 0) {
		return fmt.Errorf("body mode requires explicit contentTypes")
	}
	if len(c.Request.ContentTypes) > 0 {
		found := false
		for _, header := range c.Request.ForwardHeaders {
			found = found || header == "content-type"
		}
		if !found {
			return fmt.Errorf("contentTypes requires forwarding the bound content-type header")
		}
	}
	for _, item := range []struct {
		headers []string
		allow   string
	}{{c.Request.ForwardHeaders, "|accept|content-type|if-match|if-none-match|if-modified-since|if-unmodified-since|if-range|range|x-organization-id|"}, {c.Response.ForwardHeaders, "|accept-ranges|cache-control|content-disposition|content-length|content-range|content-type|etag|last-modified|"}} {
		prev := ""
		for _, h := range item.headers {
			if h <= prev || !strings.Contains(item.allow, "|"+h+"|") {
				return fmt.Errorf("invalid header policy")
			}
			prev = h
		}
	}
	switch c.AccessMode {
	case "public_authn":
		if c.ActionID != nil || c.Resource != nil || len(vars) > 0 {
			return fmt.Errorf("public_authn cannot bind action/resource")
		}
	case "authorized":
		if c.ActionID == nil || !capabilityToken(*c.ActionID) || c.Resource == nil || !capabilityToken(c.Resource.ResourceType) {
			return fmt.Errorf("authorized capability needs action/resource")
		}
		r := c.Resource.ID
		if r.Kind != "constant" && !capabilityFormat(r.Format) {
			return fmt.Errorf("invalid extractor format")
		}
		switch r.Kind {
		case "pathSegment":
			found := false
			for _, name := range vars {
				found = found || name == r.Name
			}
			if !found {
				return fmt.Errorf("path extractor mismatch")
			}
		case "queryScalar":
			if c.Query.Mode != "exact" {
				return fmt.Errorf("query extractor mismatch")
			}
			found := false
			for _, p := range c.Query.Parameters {
				if p.Name == r.Name && p.Format == r.Format && p.Required && !p.Repeated {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("query extractor missing required parameter")
			}
		case "jsonPointer":
			if c.Request.Body != "json" || !strings.HasPrefix(r.Pointer, "/") || strings.Contains(r.Pointer, "//") {
				return fmt.Errorf("invalid JSON extractor")
			}
		case "constant":
			if !capabilityToken(r.Value) {
				return fmt.Errorf("invalid constant extractor")
			}
		default:
			return fmt.Errorf("unknown extractor")
		}
	default:
		return fmt.Errorf("invalid access mode")
	}
	digest, e := HttpCapabilityContractDigest(c)
	if e != nil {
		return e
	}
	if !validDigest(c.ContractDigest) || digest != c.ContractDigest {
		return fmt.Errorf("contractDigest mismatch")
	}
	return nil
}
func fieldIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for i, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
func validateGeneration(provider string, c StageHttpCapabilityGeneration) error {
	if err := validateResponseResources(c); err != nil {
		return err
	}
	if err := validateBatchReferences(c.Capabilities); err != nil {
		return err
	}
	if !capabilityToken(provider) || c.SchemaVersion != 1 || c.Generation == 0 {
		return fmt.Errorf("invalid generation")
	}
	seen := map[string]bool{}
	for _, v := range c.Capabilities {
		if e := validateCapability(v); e != nil {
			return e
		}
		key := fmt.Sprint(v.CapabilityID, "/", v.Version)
		if seen[key] {
			return fmt.Errorf("duplicate capability")
		}
		seen[key] = true
	}
	for i, a := range c.Capabilities {
		if !a.Enabled {
			continue
		}
		for _, b := range c.Capabilities[i+1:] {
			if !b.Enabled || a.Method != b.Method {
				continue
			}
			aa, bb := strings.Split(a.PathTemplate, "/"), strings.Split(b.PathTemplate, "/")
			overlap := len(aa) == len(bb)
			if overlap {
				for i := range aa {
					if aa[i] != bb[i] && !strings.HasPrefix(aa[i], "{") && !strings.HasPrefix(bb[i], "{") {
						overlap = false
					}
				}
			}
			if overlap {
				return fmt.Errorf("overlapping enabled HTTP capabilities")
			}
		}
	}
	d, e := HttpCapabilityCatalogDigest(provider, c)
	if e != nil {
		return e
	}
	if !validDigest(c.CatalogDigest) || d != c.CatalogDigest {
		return fmt.Errorf("catalogDigest mismatch")
	}
	return nil
}
