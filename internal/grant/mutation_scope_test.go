package grant

import (
	"encoding/json"
	"testing"
)

func mutationScopeCapability(method string) HttpCapability {
	action := "rows.write"
	c := HttpCapability{CapabilityID: "rows-write", Version: 1, Enabled: true, AccessMode: "authorized", Method: method, PathTemplate: "/rows", ActionID: &action,
		Resource: &HttpCapabilityResource{ResourceType: "rows", ID: HttpResourceExtractor{Kind: "constant", Value: "collection"}},
		Query:    HttpQueryPolicy{Mode: "none"}, Request: HttpRequestPolicy{Body: "json", MaxBytes: 65536}, Response: HttpResponsePolicy{MaxBytes: 65536, Redirects: "deny"},
		RecordScope: &HttpRecordScopePolicy{Mutation: true, Transport: "header-json", ScopeHeader: "X-Authz-Scope", Grammar: "json", MaxIDs: 5000, RowKey: "parent", AllowedFields: []string{"parent"}}}
	if method == "DELETE" {
		c.Request.Body, c.Request.MaxBytes = "none", 0
	}
	return c
}

func TestMutationScopeRequiresExplicitBoundedPolicy(t *testing.T) {
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		if err := validateTestCapability(mutationScopeCapability(method)); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	for name, change := range map[string]func(*HttpCapability){
		"missing opt-in":       func(c *HttpCapability) { c.RecordScope.Mutation = false },
		"put":                  func(c *HttpCapability) { c.Method = "PUT" },
		"get":                  func(c *HttpCapability) { c.Method = "GET" },
		"expression transport": func(c *HttpCapability) { c.RecordScope.Transport = ""; c.RecordScope.Grammar = "fexpr" },
		"record extractor":     func(c *HttpCapability) { c.Resource.ID.Kind = "pathSegment"; c.Resource.ID.Value = "id" },
		"unbounded body":       func(c *HttpCapability) { c.Request.MaxBytes = 0 },
		"opaque body":          func(c *HttpCapability) { c.Request.Body = "opaque" },
		"overflow":             func(c *HttpCapability) { c.RecordScope.MaxIDs = 5001 },
		"query": func(c *HttpCapability) {
			c.Query = HttpQueryPolicy{Mode: "exact", Parameters: []HttpQueryParameter{{Name: "filter", Format: "text", MaxBytes: 1}}}
		},
		"context":     func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"hint"} },
		"filter role": func(c *HttpCapability) { c.RecordScope.FilterParameter = "filter" },
		"pagination":  func(c *HttpCapability) { c.RecordScope.Pagination = &HttpPaginationPolicy{PageParameter: "page"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := mutationScopeCapability("PATCH")
			change(&c)
			if err := validateTestCapability(c); err == nil {
				t.Fatal("unsafe mutation policy admitted")
			}
		})
	}
}

func TestScopeContextParametersAreExplicitAndBounded(t *testing.T) {
	makeRead := func() HttpCapability {
		c := mutationScopeCapability("GET")
		c.Request.Body, c.Request.MaxBytes = "none", 0
		c.Query = HttpQueryPolicy{Mode: "exact", Parameters: []HttpQueryParameter{{Name: "filter", Format: "text", MaxBytes: 3500}, {Name: "filterId", Format: "asciiToken"}, {Name: "parentId", Format: "asciiToken"}}}
		c.RecordScope.Mutation = false
		c.RecordScope.FilterParameter = "filter"
		c.RecordScope.MaxFilterBytes = 3500
		c.RecordScope.ContextParameters = []string{"filterId", "parentId"}
		return c
	}
	if err := validateTestCapability(makeRead()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*HttpCapability){
		"undeclared":     func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"missing"} },
		"duplicate":      func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"parentId", "parentId"} },
		"unordered":      func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"parentId", "filterId"} },
		"role collision": func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"filter"} },
		"repeated":       func(c *HttpCapability) { c.Query.Parameters[1].Repeated = true },
		"legacy": func(c *HttpCapability) {
			c.RecordScope.Transport = ""
			c.RecordScope.ScopeHeader = ""
			c.RecordScope.Grammar = "fexpr"
			c.RecordScope.MaxIDs = 100
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := makeRead()
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe context admitted")
			}
		})
	}
}

func TestMutationScopeCatalogRoundTrip(t *testing.T) {
	catalog := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1}
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		c := mutationScopeCapability(method)
		c.CapabilityID = "rows-" + method
		c.Request.Authorization = "trusted-identity"
		c.OrganizationContext = "resolved"
		var err error
		c.ContractDigest, err = HttpCapabilityContractDigest(c)
		if err != nil {
			t.Fatal(err)
		}
		catalog.Capabilities = append(catalog.Capabilities, c)
	}
	var err error
	catalog.CatalogDigest, err = HttpCapabilityCatalogDigest("rows", catalog)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	var decoded StageHttpCapabilityGeneration
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := validateGeneration("rows", decoded); err != nil {
		t.Fatal(err)
	}
}
