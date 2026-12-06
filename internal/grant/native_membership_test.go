package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func nativeMembershipCapability(t *testing.T) HttpCapability {
	t.Helper()
	raw, err := os.ReadFile("testdata/native-query-membership.json")
	if err != nil {
		t.Fatal(err)
	}
	var cap HttpCapability
	if err := json.Unmarshal(raw, &cap); err != nil {
		t.Fatal(err)
	}
	return cap
}

func TestNativeMembershipIndependentDigestFixture(t *testing.T) {
	c := nativeMembershipCapability(t)
	const contract = "sha256:498878a040cf07273fdb15ad30e1eb03a0fd75af554e6bcfba9acbbff8702e60"
	const catalog = "sha256:f550cc6cfc72e1ad709334196b9170b7eb60dcc434c7daa0e2b2149d2cd3b5ef"
	got, err := HttpCapabilityContractDigest(c)
	if err != nil || got != contract || c.ContractDigest != contract {
		t.Fatalf("contract digest: %s %v", got, err)
	}
	stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}, CatalogDigest: catalog}
	got, err = HttpCapabilityCatalogDigest("records", stage)
	if err != nil || got != catalog {
		t.Fatalf("typed catalog digest: %s %v", got, err)
	}
	if err := validateGeneration("records", stage); err != nil {
		t.Fatal(err)
	}
	// This independent fixture is authored with jq ordered JSON plus shasum,
	// not Grant's own digest implementation.
	for name, change := range map[string]func(*HttpCapability){
		"carrier":     func(c *HttpCapability) { c.RecordScope.ScopeParameter = "_other" },
		"reference":   func(c *HttpCapability) { c.RecordScope.ScopeReference = "@catalog.query._other" },
		"width":       func(c *HttpCapability) { c.RecordScope.TokenLength++ },
		"format":      func(c *HttpCapability) { c.RecordScope.TokenFormat = "other" },
		"expressions": func(c *HttpCapability) { c.RecordScope.MaxExpressions++ },
		"URL":         func(c *HttpCapability) { c.RecordScope.MaxEncodedURLBytes++ },
		"pointer":     func(c *HttpCapability) { v := "/rows"; c.ResponseProjection.ListItemsPointer = &v },
		"fields":      func(c *HttpCapability) { c.ResponseProjection.Fields = []string{"id"} },
		"internal":    func(c *HttpCapability) { c.ResponseProjection.InternalScopeField = "owner" },
		"envelope":    func(c *HttpCapability) { c.ResponseProjection.EnvelopeFields = []string{"items"} },
		"query":       func(c *HttpCapability) { c.ResponseProjection.QueryParameter = "fields" },
	} {
		t.Run(name, func(t *testing.T) {
			c := nativeMembershipCapability(t)
			change(&c)
			got, err := HttpCapabilityContractDigest(c)
			if err != nil || got == contract {
				t.Fatal("policy change was not digest-bound", err)
			}
		})
	}
}

func TestNativeMembershipPolicyAdmission(t *testing.T) {
	for name, change := range map[string]func(*HttpCapability){
		"method":                 func(c *HttpCapability) { c.Method = "POST" },
		"body":                   func(c *HttpCapability) { c.Request.Body = "json"; c.Request.MaxBytes = 100 },
		"identity":               func(c *HttpCapability) { c.Request.Authorization = "forward-user" },
		"header":                 func(c *HttpCapability) { c.RecordScope.ScopeHeader = "X-Authz-Scope" },
		"mutation":               func(c *HttpCapability) { c.RecordScope.Mutation = true },
		"grammar":                func(c *HttpCapability) { c.RecordScope.Grammar = "json" },
		"projection":             func(c *HttpCapability) { c.ResponseProjection = nil },
		"context":                func(c *HttpCapability) { c.RecordScope.ContextParameters = []string{"hint"} },
		"empty carrier":          func(c *HttpCapability) { c.RecordScope.ScopeParameter = "" },
		"public carrier alias":   func(c *HttpCapability) { c.RecordScope.ScopeParameter = "FILTER" },
		"expression reference":   func(c *HttpCapability) { c.RecordScope.ScopeReference = "@query.ids || true" },
		"template reference":     func(c *HttpCapability) { c.RecordScope.ScopeReference = "${ids}" },
		"zero width":             func(c *HttpCapability) { c.RecordScope.TokenLength = 0 },
		"wide token":             func(c *HttpCapability) { c.RecordScope.TokenLength = 257 },
		"other domain":           func(c *HttpCapability) { c.RecordScope.TokenFormat = "asciiToken" },
		"one expression":         func(c *HttpCapability) { c.RecordScope.MaxExpressions = 1 },
		"zero URL":               func(c *HttpCapability) { c.RecordScope.MaxEncodedURLBytes = 0 },
		"ID overflow":            func(c *HttpCapability) { c.RecordScope.MaxIDs = 5001 },
		"legacy transport":       func(c *HttpCapability) { c.RecordScope.Transport = "" },
		"header transport":       func(c *HttpCapability) { c.RecordScope.Transport = "header-json" },
		"wrong selector":         func(c *HttpCapability) { c.ResponseProjection.InternalScopeField = "owner" },
		"conflicting projection": func(c *HttpCapability) { c.ResponseProjection.QueryParameter = "other" },
		"both pointers":          func(c *HttpCapability) { v := ""; c.ResponseProjection.RecordPointer = &v },
		"missing pointers":       func(c *HttpCapability) { c.ResponseProjection.ListItemsPointer = nil },
		"nested envelope":        func(c *HttpCapability) { v := "/outer/items"; c.ResponseProjection.ListItemsPointer = &v },
		"missing envelope":       func(c *HttpCapability) { c.ResponseProjection.EnvelopeFields = nil },
		"missing items member":   func(c *HttpCapability) { c.ResponseProjection.EnvelopeFields = []string{"page"} },
		"unordered envelope":     func(c *HttpCapability) { c.ResponseProjection.EnvelopeFields = []string{"page", "items"} },
		"empty fields":           func(c *HttpCapability) { c.ResponseProjection.Fields = nil },
		"unordered fields":       func(c *HttpCapability) { c.ResponseProjection.Fields = []string{"name", "id"} },
		"field wildcard":         func(c *HttpCapability) { c.ResponseProjection.Fields = []string{"profile.*"} },
		"field modifier":         func(c *HttpCapability) { c.ResponseProjection.Fields = []string{"profile:each"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := nativeMembershipCapability(t)
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe native membership policy admitted")
			}
		})
	}
	for _, id := range []string{"", "short", "UPPERCASE123", "lower|case12", "lower_case12", "lower%case12", "lower\\case12", "lower日本語12"} {
		if nativeMembershipToken(id, 12) {
			t.Fatalf("unsafe token admitted: %q", id)
		}
	}
	if !nativeMembershipToken("record000001", 12) || !nativeMembershipToken("a", 1) || !nativeMembershipToken(strings.Repeat("a", 256), 256) {
		t.Fatal("configured token width is not generic")
	}
}

func TestNativeCarrierOwnership(t *testing.T) {
	for _, reference := range []string{"@arbitrary.query._ids", "other.namespace._ids"} {
		c := nativeMembershipCapability(t)
		c.RecordScope.ScopeReference = reference
		if err := validateTestCapability(c); err != nil {
			t.Fatal("opaque backend reference prefix rejected", reference, err)
		}
	}
	for _, reference := range []string{"@arbitrary.query.filter", "@arbitrary.query._IDS", "_ids", "@_ids"} {
		c := nativeMembershipCapability(t)
		c.RecordScope.ScopeReference = reference
		if validateTestCapability(c) == nil {
			t.Fatal("unowned or non-dotted reference admitted", reference)
		}
	}
	for _, name := range []string{"filter", "sort", "fields", "page", "perPage", "skipTotal", "FILTER", "FIELDS"} {
		c := nativeMembershipCapability(t)
		c.RecordScope.ScopeParameter = name
		c.RecordScope.ScopeReference = "@arbitrary.query." + name
		if validateTestCapability(c) == nil {
			t.Fatal("server carrier collided with a public query role", name)
		}
	}
	for role, change := range map[string]func(*HttpCapability){
		"filter":              func(c *HttpCapability) { c.RecordScope.FilterParameter = "_IDS" },
		"sort":                func(c *HttpCapability) { c.RecordScope.SortParameter = "_IDS" },
		"scope projection":    func(c *HttpCapability) { c.RecordScope.ProjectionParameter = "_IDS" },
		"response projection": func(c *HttpCapability) { c.ResponseProjection.QueryParameter = "_IDS" },
		"page":                func(c *HttpCapability) { c.RecordScope.Pagination.PageParameter = "_IDS" },
		"page size":           func(c *HttpCapability) { c.RecordScope.Pagination.PageSizeParameter = "_IDS" },
		"total":               func(c *HttpCapability) { c.RecordScope.Pagination.SkipTotalParameter = "_IDS" },
	} {
		c := nativeMembershipCapability(t)
		change(&c)
		if validateNativeQueryMembership(c) == nil {
			t.Fatal("native ownership boundary accepted an aliased query role", role)
		}
	}
}

func TestResponseProjectionWithoutScopeAndQueryFallback(t *testing.T) {
	c := nativeMembershipCapability(t)
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField = ""
	c.ResponseProjection.QueryParameter = "fields"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("constant-action list projection", err)
	}
	c.Query = HttpQueryPolicy{Mode: "none"}
	c.ResponseProjection.QueryParameter = ""
	if err := validateTestCapability(c); err != nil {
		t.Fatal("default-only projection invented a native query parameter", err)
	}
	root := ""
	c.ResponseProjection.RecordPointer, c.ResponseProjection.ListItemsPointer = &root, nil
	c.ResponseProjection.EnvelopeFields = nil
	c.ResponseProjection.InternalScopeField = "parent"
	c.PathTemplate = "/records/{id}"
	c.Resource.ID = HttpResourceExtractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("exact checked-resource selector", err)
	}
	raw, _ := json.Marshal(c.ResponseProjection)
	if !bytes.HasPrefix(raw, []byte(`{"recordPointer":"","fields":`)) {
		t.Fatal("root pointer spelling or order changed", string(raw))
	}
	c.Resource.ID = HttpResourceExtractor{Kind: "constant", Value: "records"}
	if validateTestCapability(c) == nil {
		t.Fatal("constant resource fabricated an internal selector")
	}
	c = nativeMembershipCapability(t)
	c.RecordScope.ProjectionParameter = ""
	c.ResponseProjection.QueryParameter = "fields"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("projection-level query role", err)
	}
}

func TestNativeMembershipAndProjectionStrictWire(t *testing.T) {
	raw, _ := json.Marshal(nativeMembershipCapability(t))
	for _, pair := range [][2]string{
		{`"responseProjection":{"listItemsPointer":"/items","fields":["id","name"],"internalScopeField":"parent","envelopeFields":["items","page","perPage","totalItems","totalPages"]}`, `"responseProjection":null`},
		{`"listItemsPointer":"/items"`, `"listItemsPointer":null`},
		{`"listItemsPointer":"/items"`, `"ListItemsPointer":"/items"`},
		{`"listItemsPointer":"/items"`, `"listItemsPointer":"/items","listItemsPointer":"/other"`},
		{`"fields":["id","name"]`, `"fields":null`},
		{`"scopeParameter":"_ids"`, `"scopeParameter":null`},
		{`"scopeParameter":"_ids"`, `"ScopeParameter":"_ids"`},
		{`"scopeParameter":"_ids"`, `"scopeParameter":"_ids","scopeParameter":"other"`},
		{`"tokenLength":12`, `"tokenLength":-1`},
		{`"tokenLength":12`, `"tokenLength":1.5`},
		{`"tokenLength":12`, `"tokenLength":18446744073709551616`},
		{`"tokenLength":12`, `"unknown":true`},
	} {
		var c HttpCapability
		wire := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(raw, wire) || json.Unmarshal(wire, &c) == nil {
			t.Fatal("unsafe policy wire admitted", pair[1])
		}
	}
}

func TestNativeMembershipCompletePagedScope(t *testing.T) {
	f := newUserAuthzFixture(t)
	f.exec(t, "DELETE FROM role_bindings WHERE id='read-collection'")
	f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1080)
 INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 SELECT printf('native-%04d',i),'user','user','conalog-grant','compos','object_type',printf('record%09d',i),'reader','active','conalog-grant','now','now' FROM n`)
	c := nativeMembershipCapability(t)
	action := "compos.read"
	c.ActionID, c.Resource.ResourceType, c.RecordScope.TokenLength = &action, "object_type", 15
	principal := applicationAuthorizationContext{UserID: "user", OrganizationID: "conalog-grant"}
	read := func(svc *Service) (*HttpRecordScope, error) {
		return capabilityAuthorizationRead(t.Context(), svc, func(ctx context.Context) (*HttpRecordScope, error) {
			return svc.authorizedRecordScope(ctx, "compos", c, principal)
		})
	}
	for _, svc := range []*Service{f.voter, f.learner} {
		scope, err := read(svc)
		if err != nil || scope == nil || len(scope.IDs) != 1080 || scope.IDs[0] != "record000000001" || scope.IDs[1079] != "record000001080" {
			t.Fatalf("incomplete native scope: %+v %v", scope, err)
		}
		canonical, _ := canonicalJSON(scope.IDs, "")
		if scope.Digest != digestBytes([]byte(canonical)) {
			t.Fatal("scope digest changed")
		}
	}
	c.RecordScope.MaxIDs = 1079
	if scope, err := read(f.voter); err == nil || scope != nil {
		t.Fatal("native scope truncated at maxIds")
	}
	c.RecordScope.MaxIDs = 1080
	f.exec(t, "UPDATE role_bindings SET resource_id='UPPER0000000001' WHERE id='native-0001'")
	if scope, err := read(f.voter); err == nil || scope != nil {
		t.Fatal("unsupported token domain returned a partial scope")
	}
	c.RecordScope.TokenLength = 200
	f.exec(t, "UPDATE role_bindings SET resource_id=printf('%0200d',CAST(substr(id,8) AS INTEGER))")
	if scope, err := read(f.voter); err == nil || scope != nil {
		t.Fatal("native scope exceeded the shared serialized byte budget")
	}
	f.exec(t, "UPDATE role_bindings SET state='disabled'")
	scope, err := read(f.learner)
	if err != nil || scope.IDs == nil || len(scope.IDs) != 0 || scope.Digest != sha256Text("[]") {
		t.Fatal("valid empty scope lost its complete digest", scope, err)
	}
}

func TestNativeMembershipResolvedScopeAndLease(t *testing.T) {
	f, ctx, identity, _ := resolvedContextFixture(t)
	f.exec(t, "UPDATE role_bindings SET resource_id=replace(resource_id,'-','')")
	c := nativeMembershipCapability(t)
	action := "compos.read"
	c.ActionID, c.Resource.ResourceType, c.RecordScope.TokenLength = &action, "object_type", 11
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond).Add(68 * time.Nanosecond)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('native-lease','delegation','conalog-grant','conalog-grant','active','Window','`+until.Format(agreementTimeLayout)+`','now','now')`)
	f.exec(t, "UPDATE role_bindings SET agreement_id='native-lease' WHERE id='read-collection'")
	for _, svc := range []*Service{f.voter, f.learner} {
		out, err := resolvedContextRead(ctx, svc, identity, c, "collection", time.Now)
		if err != nil || !out.Allowed || out.RecordScope == nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection1", "collection2"}) || !out.RecordScope.expiresAt.Equal(until) {
			t.Fatalf("resolved native scope or nanosecond lease lost: %+v %v", out, err)
		}
	}
}
