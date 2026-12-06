package grant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func pepMutationCapability(method string) HttpCapability {
	c := mutationScopeCapability(method)
	c.CapabilityID = "rows-" + method
	c.OrganizationContext = "resolved"
	c.Request.Authorization = "service-token"
	c.RecordScope.Transport, c.RecordScope.ScopeHeader = "pep-mutation", ""
	c.RecordScope.TokenLength, c.RecordScope.TokenFormat = 11, "lowerAsciiAlnum"
	c.Request.FieldConstraints = &HttpFieldConstraintsPolicy{AllowedFields: []string{"name"}, Domain: "rows"}
	c.Request.ScopeBinding = &HttpScopeBindingPolicy{Source: "lookup", Domain: "rows", IdentityField: "id", ParentField: "parent", PathVariable: "id", LookupPathTemplate: "/rows/{id}", LookupQuery: "fields=id%2Cparent", MaxLookupBytes: 16384, Invariants: HttpScopeBindingInvariants{true, true, true}}
	c.PathTemplate = "/rows/{id}"
	if method == "POST" {
		c.PathTemplate = "/rows"
		c.Request.FieldConstraints.AllowedFields = []string{"name", "parent"}
		c.Request.FieldConstraints.RequiredFields = []string{"parent"}
		c.Request.ScopeBinding.Source = "body"
		c.Request.ScopeBinding.PathVariable, c.Request.ScopeBinding.LookupPathTemplate, c.Request.ScopeBinding.LookupQuery, c.Request.ScopeBinding.MaxLookupBytes = "", "", "", 0
	}
	if method == "DELETE" {
		c.Request.FieldConstraints.AllowedFields = []string{}
	}
	return c
}

func TestPEPMutationMetadataAdmission(t *testing.T) {
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		c := pepMutationCapability(method)
		if err := validateTestCapability(c); err != nil {
			t.Fatal(method, err)
		}
		raw, _ := json.Marshal(c)
		var roundtrip HttpCapability
		if err := json.Unmarshal(raw, &roundtrip); err != nil || validateTestCapability(roundtrip) != nil {
			t.Fatal("mutation wire roundtrip", method, err)
		}
	}
	for name, change := range map[string]func(*HttpCapability){
		"missing fields":        func(c *HttpCapability) { c.Request.FieldConstraints = nil },
		"missing binding":       func(c *HttpCapability) { c.Request.ScopeBinding = nil },
		"domain mismatch":       func(c *HttpCapability) { c.Request.FieldConstraints.Domain = "other" },
		"reparent":              func(c *HttpCapability) { c.Request.FieldConstraints.AllowedFields = []string{"name", "parent"} },
		"identity write":        func(c *HttpCapability) { c.Request.FieldConstraints.AllowedFields = []string{"id", "name"} },
		"required subset":       func(c *HttpCapability) { c.Request.FieldConstraints.RequiredFields = []string{"missing"} },
		"nested field":          func(c *HttpCapability) { c.Request.FieldConstraints.AllowedFields = []string{"name.value"} },
		"mutable parent":        func(c *HttpCapability) { c.Request.ScopeBinding.Invariants.ParentImmutableInDomain = false },
		"caller IDs":            func(c *HttpCapability) { c.Request.ScopeBinding.Invariants.ServerAssignedIdentityInDomain = false },
		"alternate writer":      func(c *HttpCapability) { c.Request.ScopeBinding.Invariants.PEPOnlyUntrustedWriters = false },
		"lookup origin":         func(c *HttpCapability) { c.Request.ScopeBinding.LookupPathTemplate = "https://other.test/rows/{id}" },
		"lookup variable":       func(c *HttpCapability) { c.Request.ScopeBinding.PathVariable = "other" },
		"lookup extra variable": func(c *HttpCapability) { c.Request.ScopeBinding.LookupPathTemplate = "/{other}/{id}" },
		"dynamic query":         func(c *HttpCapability) { c.Request.ScopeBinding.LookupQuery = "fields={client}" },
		"query duplicate":       func(c *HttpCapability) { c.Request.ScopeBinding.LookupQuery = "fields=id&fields=parent" },
		"lookup overflow":       func(c *HttpCapability) { c.Request.ScopeBinding.MaxLookupBytes = 1048577 },
		"ID overflow":           func(c *HttpCapability) { c.RecordScope.MaxIDs = 5001 },
		"read carrier":          func(c *HttpCapability) { c.RecordScope.ScopeParameter = "_ids" },
		"read budget":           func(c *HttpCapability) { c.RecordScope.MaxExpressions = 200 },
		"header":                func(c *HttpCapability) { c.RecordScope.ScopeHeader = "X-Authz-Scope" },
		"legacy transport":      func(c *HttpCapability) { c.RecordScope.Transport = "header-json" },
		"PUT binding":           func(c *HttpCapability) { c.Method = "PUT" },
	} {
		t.Run(name, func(t *testing.T) {
			c := pepMutationCapability("PATCH")
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe scoped mutation admitted")
			}
		})
	}
	c := pepMutationCapability("PUT")
	c.RecordScope, c.Request.ScopeBinding = nil, nil
	if err := validateTestCapability(c); err != nil {
		t.Fatal("fields-only unsafe neighbor", err)
	}
	c.Request.Authorization = "forward-user"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("classified other credential mode", err)
	}
	c = pepMutationCapability("POST")
	root := ""
	c.ResponseProjection = &HttpResponseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("private POST success projection", err)
	}
	c.Method, c.Request.Body, c.Request.MaxBytes = "DELETE", "none", 0
	if validateTestCapability(c) == nil {
		t.Fatal("DELETE success projection admitted")
	}
}

func TestPEPMutationMetadataStrictWireAndDigest(t *testing.T) {
	c := pepMutationCapability("PATCH")
	raw, _ := json.Marshal(c.Request)
	if !bytes.Contains(raw, []byte(`"fieldConstraints":{"allowedFields":["name"],"domain":"rows"},"scopeBinding":`)) || !bytes.HasSuffix(raw, []byte(`"invariants":{"parentImmutableInDomain":true,"serverAssignedIdentityInDomain":true,"pepOnlyUntrustedWriters":true}}}`)) {
		t.Fatal("request metadata order changed", string(raw))
	}
	for _, pair := range [][2]string{
		{`"fieldConstraints":{"allowedFields":["name"],"domain":"rows"}`, `"fieldConstraints":null`},
		{`"fieldConstraints":`, `"FieldConstraints":`},
		{`"allowedFields":["name"]`, `"allowedFields":null`},
		{`"domain":"rows"`, `"Domain":"rows"`},
		{`"domain":"rows"`, `"domain":"rows","domain":"other"`},
		{`"parentImmutableInDomain":true`, `"parentImmutableInDomain":null`},
		{`"parentImmutableInDomain":true`, `"parentImmutableInDomain":true,"parentImmutableInDomain":false`},
		{`"parentImmutableInDomain":true`, `"unknown":true`},
	} {
		wire := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		var request HttpRequestPolicy
		if bytes.Equal(wire, raw) || json.Unmarshal(wire, &request) == nil {
			t.Fatal("unsafe request metadata wire admitted", pair[1])
		}
	}
	before, _ := HttpCapabilityContractDigest(c)
	c.Request.FieldConstraints.Domain = "other"
	after, _ := HttpCapabilityContractDigest(c)
	if before == after {
		t.Fatal("domain declaration not digest-bound")
	}
	legacy := mutationScopeCapability("PATCH")
	raw, _ = json.Marshal(legacy.Request)
	if bytes.Contains(raw, []byte("fieldConstraints")) || bytes.Contains(raw, []byte("scopeBinding")) {
		t.Fatal("legacy request omission changed")
	}
}

func TestPEPMutationLookupDenialMetadata(t *testing.T) {
	makeCapability := func() HttpCapability {
		c := pepMutationCapability("PATCH")
		c.Response.ErrorStatuses = []int{400, 404}
		c.Request.ScopeBinding.DenialResponse = &HttpDataConditionDenialResponse{Status: 404, Body: json.RawMessage(`{"code":404,"message":"not found"}`)}
		return c
	}
	c := makeCapability()
	if err := validateTestCapability(c); err != nil {
		t.Fatal("valid lookup denial", err)
	}
	c.Method, c.Request.Body, c.Request.MaxBytes = "DELETE", "none", 0
	c.Request.FieldConstraints.AllowedFields = []string{}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("DELETE lookup denial", err)
	}
	for name, change := range map[string]func(*HttpCapability){
		"body binding":      func(c *HttpCapability) { c.Request.ScopeBinding.Source = "body" },
		"other status":      func(c *HttpCapability) { c.Request.ScopeBinding.DenialResponse.Status = 403 },
		"undeclared status": func(c *HttpCapability) { c.Response.ErrorStatuses = []int{400} },
		"array body":        func(c *HttpCapability) { c.Request.ScopeBinding.DenialResponse.Body = json.RawMessage(`[]`) },
		"duplicate body": func(c *HttpCapability) {
			c.Request.ScopeBinding.DenialResponse.Body = json.RawMessage(`{"code":404,"code":403}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := makeCapability()
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe lookup denial metadata admitted")
			}
		})
	}
	c = makeCapability()
	prefix, suffix := `{"message":"`, `"}`
	c.Request.ScopeBinding.DenialResponse.Body = json.RawMessage(prefix + strings.Repeat("x", 4096-len(prefix)-len(suffix)) + suffix)
	if err := validateTestCapability(c); err != nil {
		t.Fatal("exact 4KiB denial neighbor", err)
	}
	c.Request.ScopeBinding.DenialResponse.Body = json.RawMessage(prefix + strings.Repeat("x", 4097-len(prefix)-len(suffix)) + suffix)
	if validateTestCapability(c) == nil {
		t.Fatal("4KiB denial overflow admitted")
	}
	c = makeCapability()
	raw, _ := json.Marshal(c)
	if !bytes.Contains(raw, []byte(`"pepOnlyUntrustedWriters":true},"denialResponse":{"status":404,"body":`)) {
		t.Fatal("denial must append after invariants", string(raw))
	}
	for _, pair := range [][2]string{
		{`"denialResponse":`, `"DenialResponse":`},
		{`"denialResponse":{"status":404,"body":{"code":404,"message":"not found"}}`, `"denialResponse":null`},
		{`"body":{"code":404,"message":"not found"}`, `"body":null`},
	} {
		wire := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		var bad HttpCapability
		if bytes.Equal(raw, wire) || json.Unmarshal(wire, &bad) == nil {
			t.Fatal("ambiguous lookup denial wire admitted", pair[1])
		}
	}
	before, _ := HttpCapabilityContractDigest(c)
	c.Request.ScopeBinding.DenialResponse = nil
	after, _ := HttpCapabilityContractDigest(c)
	if before == after {
		t.Fatal("lookup denial is not digest-bound")
	}
}

func TestPEPMutationCompleteDomainInventory(t *testing.T) {
	bound := pepMutationCapability("POST")
	for _, mode := range []string{"service-token", "forward-user", "trusted-identity", ""} {
		alias := pepMutationCapability("PUT")
		alias.Request.ScopeBinding, alias.RecordScope = nil, nil
		alias.Request.Authorization = mode
		if validateMutationDomainInventory([]HttpCapability{bound, alias}) == nil {
			t.Fatal("unbound unsafe alias into protected domain admitted", mode)
		}
		alias.Request.FieldConstraints.Domain = "other"
		if err := validateMutationDomainInventory([]HttpCapability{bound, alias}); err != nil {
			t.Fatal("explicit unrelated domain rejected", mode, err)
		}
		alias.Request.FieldConstraints = nil
		alias.Enabled = false
		if validateMutationDomainInventory([]HttpCapability{bound, alias}) == nil {
			t.Fatal("unclassified disabled unsafe route escaped complete inventory")
		}
	}
	if err := validateMutationDomainInventory([]HttpCapability{mutationScopeCapability("POST")}); err != nil {
		t.Fatal("legacy non-opted catalog changed", err)
	}
}

func TestPEPMutationResolvedPermissionScopeAndLease(t *testing.T) {
	f, ctx, identity, _ := resolvedContextFixture(t)
	f.exec(t, "UPDATE role_bindings SET resource_id=replace(resource_id,'-','')")
	c := pepMutationCapability("PATCH")
	action := "compos.write"
	c.ActionID, c.Resource.ResourceType = &action, "object_type"
	out, err := resolvedContextRead(ctx, f.voter, identity, c, "collection", time.Now)
	if err != nil || len(out.RecordScope.IDs) != 0 || out.RecordScope.Digest != sha256Text("[]") {
		t.Fatal("read authority became a mutation parent grant", out, err)
	}
	f.exec(t, `INSERT INTO actions(id,provider_id,code,name,risk_level,created_at,updated_at) VALUES('compos.write','compos','write','Write','low','now','now')`)
	f.exec(t, "INSERT INTO role_actions(role_id,action_id) VALUES('reader','compos.write')")
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond).Add(68 * time.Nanosecond)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('mutation-lease','delegation','conalog-grant','conalog-grant','active','Window','`+until.Format(agreementTimeLayout)+`','now','now')`)
	f.exec(t, "UPDATE role_bindings SET agreement_id='mutation-lease' WHERE id='read-collection'")
	out, err = resolvedContextRead(ctx, f.learner, identity, c, "collection", time.Now)
	if err != nil || !out.Allowed || strings.Join(out.RecordScope.IDs, ",") != "collection1" || !out.RecordScope.expiresAt.Equal(until) || out.RecordScope.Digest != sha256Text(`["collection1"]`) {
		t.Fatal("exact action scope or nanosecond lease lost", out, err)
	}
}

func TestPEPMutationInventoryPublicationAndActivation(t *testing.T) {
	f := newUserAuthzFixture(t)
	c := pepMutationCapability("POST")
	action := "compos.read"
	c.ActionID = &action
	c.ContractDigest, _ = HttpCapabilityContractDigest(c)
	stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}}
	stage.CatalogDigest, _ = HttpCapabilityCatalogDigest("compos", stage)
	if _, err := f.voter.StageHttpCapabilityGenerationAdmin(t.Context(), "compos", stage); err != nil {
		t.Fatal("valid complete inventory did not publish", err)
	}
	canonical, _ := generationJSON("compos", stage)
	alias := pepMutationCapability("PUT")
	alias.ActionID, alias.RecordScope, alias.Request.ScopeBinding, alias.Request.FieldConstraints = &action, nil, nil, nil
	broken := stage
	broken.Capabilities = append([]HttpCapability{c}, alias)
	badCanonical, _ := generationJSON("compos", broken)
	if _, err := f.voter.store.Exec(t.Context(), "UPDATE provider_http_capability_sets SET canonical_json=? WHERE provider_id='compos' AND generation=1", badCanonical); err != nil {
		t.Fatal(err)
	}
	activate := ActivateHttpCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: stage.CatalogDigest}
	if _, err := f.voter.ActivateHttpCapabilityGenerationAdmin(t.Context(), "compos", activate); err == nil {
		t.Fatal("activation ignored an unclassified unsafe alias in the stored full catalog")
	}
	rows, err := f.voter.store.Query(t.Context(), ReadStrong, "SELECT * FROM provider_http_capability_active WHERE provider_id='compos'")
	if err != nil || len(rows) != 0 {
		t.Fatal("failed activation changed the live pointer", rows, err)
	}
	if _, err := f.voter.store.Exec(t.Context(), "UPDATE provider_http_capability_sets SET canonical_json=? WHERE provider_id='compos' AND generation=1", canonical); err != nil {
		t.Fatal(err)
	}
	if _, err := f.voter.ActivateHttpCapabilityGenerationAdmin(t.Context(), "compos", activate); err != nil {
		t.Fatal("valid stored neighbor did not activate", err)
	}
}
