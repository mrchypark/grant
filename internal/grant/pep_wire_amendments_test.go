package grant

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestPEPDataSortMetadata(t *testing.T) {
	c := dataConditionsCapability(t)
	c.DataConditions.SortParameter = "sort"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("matching scoped sort", err)
	}
	c.RecordScope.SortParameter = ""
	if err := validateTestCapability(c); err != nil {
		t.Fatal("explicit data sort with no scope sort", err)
	}
	c.RecordScope.SortParameter = "other"
	if validateTestCapability(c) == nil {
		t.Fatal("conflicting sort roles accepted")
	}
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField, c.ResponseProjection.QueryParameter = "", "fields"
	c.DataConditions.AllowedFields = []string{"id", "name"}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("unscoped signed sort", err)
	}
	for _, role := range []string{"fields", "filter", "plantId", "missing"} {
		c.DataConditions.SortParameter = role
		if validateTestCapability(c) == nil {
			t.Fatal("ambiguous or undeclared sort accepted", role)
		}
	}
	c.DataConditions.SortParameter = "sort"
	raw, err := json.Marshal(c)
	if err != nil || !bytes.HasSuffix(raw, []byte(`},"sortParameter":"sort"}}`)) {
		t.Fatal("data sort must serialize after denialResponse", string(raw), err)
	}
}

func TestPEPExplicitDottedFilterWhitelist(t *testing.T) {
	c := dataConditionsCapability(t)
	c.RecordScope.AllowedFields = []string{"id", "metadata.enabled", "metadata.source", "parent"}
	c.DataConditions.AllowedFields = slices.Clone(c.RecordScope.AllowedFields)
	c.DataConditions.SortParameter = "sort"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("explicit dotted filter paths", err)
	}
	for _, field := range []string{"metadata..leaf", "metadata.*", "metadata[0].leaf", "metadata.leaf:lower", "@request.value", "metadata.leaf()", "metadata."} {
		bad := dataConditionsCapability(t)
		bad.RecordScope.AllowedFields = []string{"id", field, "parent"}
		if validateTestCapability(bad) == nil {
			t.Fatal("nonordinary filter path admitted", field)
		}
	}
	for _, change := range []func(*HttpCapability){
		func(c *HttpCapability) { c.RecordScope.RowKey = "metadata.parent" },
		func(c *HttpCapability) { c.RecordScope.ScopeParameter = "carrier.ids" },
		func(c *HttpCapability) { c.RecordScope.ScopeReference = "@catalog.query._ids.child" },
		func(c *HttpCapability) { c.DataConditions.AllowedFields = []string{"id", "metadata", "parent"} },
		func(c *HttpCapability) { c.DataConditions.Rules[0].Field = "metadata.enabled" },
	} {
		bad := c
		scope, criteria := *c.RecordScope, *c.DataConditions
		bad.RecordScope, bad.DataConditions = &scope, &criteria
		bad.DataConditions.Rules = slices.Clone(c.DataConditions.Rules)
		change(&bad)
		if validateTestCapability(bad) == nil {
			t.Fatal("dotted client whitelist broadened a root selector or exact allowlist")
		}
	}
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField, c.ResponseProjection.QueryParameter = "", "fields"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("unscoped explicit dotted client whitelist", err)
	}
	c.DataConditions.AllowedFields = []string{"id", "metadata.*", "parent"}
	if validateTestCapability(c) == nil {
		t.Fatal("unscoped wildcard filter grant admitted")
	}
	mutation := pepMutationCapability("PATCH")
	mutation.Request.ScopeBinding.ParentField = "metadata.parent"
	if validateTestCapability(mutation) == nil {
		t.Fatal("mutation selector ceased to be root-only")
	}
}

func TestPEPQueryOmissionMetadata(t *testing.T) {
	c := dataConditionsCapability(t)
	c.Query.Parameters = append(c.Query.Parameters, HttpQueryParameter{Name: "groupfilterId", Format: "text", MaxBytes: 64, OmitFromUpstream: true})
	slices.SortFunc(c.Query.Parameters, func(a, b HttpQueryParameter) int { return strings.Compare(a.Name, b.Name) })
	if err := validateTestCapability(c); err != nil {
		t.Fatal("declared no-op routing hint", err)
	}
	before, _ := HttpCapabilityContractDigest(c)
	q, err := canonicalQuery(c.Query, "groupfilterId=hint&plantId=plant")
	if err != nil || q["groupfilterId"] != "hint" {
		t.Fatal("original hint must remain validated and request-bound", q, err)
	}
	for _, rawQuery := range []string{"groupfilterId=x&groupfilterId=y", "groupfilterId=" + strings.Repeat("x", 65), "GroupfilterId=x"} {
		if _, err := canonicalQuery(c.Query, rawQuery); err == nil {
			t.Fatal("invalid routing hint admitted", rawQuery)
		}
	}
	for i, q := range c.Query.Parameters {
		copy := c
		copy.Query.Parameters = slices.Clone(c.Query.Parameters)
		copy.Query.Parameters[i].OmitFromUpstream = true
		if q.Name != "groupfilterId" && validateTestCapability(copy) == nil {
			t.Fatal("selection role could be stripped", q.Name)
		}
	}
	for _, change := range []func(*HttpCapability){
		func(c *HttpCapability) { c.Query.Parameters[2].Required = true },
		func(c *HttpCapability) { c.Query.Parameters[2].Repeated = true },
		func(c *HttpCapability) { c.Query.Parameters[2].Name = "PlantId" },
		func(c *HttpCapability) { c.Query.Parameters[2].Name = "_IDS" },
	} {
		bad := c
		bad.Query.Parameters = slices.Clone(c.Query.Parameters)
		change(&bad)
		slices.SortFunc(bad.Query.Parameters, func(a, b HttpQueryParameter) int { return strings.Compare(a.Name, b.Name) })
		if validateTestCapability(bad) == nil {
			t.Fatal("unsafe routing hint metadata admitted")
		}
	}
	raw, _ := json.Marshal(c.Query.Parameters[2])
	if !bytes.HasSuffix(raw, []byte(`,"omitFromUpstream":true}`)) {
		t.Fatal("omitFromUpstream must be last", string(raw))
	}
	for _, wire := range []string{
		`{"name":"hint","format":"text","required":false,"maxBytes":64,"OmitFromUpstream":true}`,
		`{"name":"hint","format":"text","required":false,"maxBytes":64,"omitFromUpstream":null}`,
		`{"name":"hint","format":"text","required":false,"maxBytes":64,"omitFromUpstream":true,"omitFromUpstream":false}`,
	} {
		var q HttpQueryParameter
		if json.Unmarshal([]byte(wire), &q) == nil {
			t.Fatal("ambiguous hint wire accepted", wire)
		}
	}
	c.Query.Parameters[2].OmitFromUpstream = false
	after, _ := HttpCapabilityContractDigest(c)
	if before == after {
		t.Fatal("routing hint behavior is not digest-bound")
	}
}

func TestPEPProjectionObjectRootMetadata(t *testing.T) {
	c := nativeMembershipCapability(t)
	c.ResponseProjection.Fields = []string{"id", "metadata"}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("ordinary object root declaration", err)
	}
	c.ResponseProjection.Fields = []string{"id", "metadata.visible"}
	if err := validateTestCapability(c); err != nil {
		t.Fatal("leaf declaration does not imply parent; PEP enforces direction", err)
	}
	c.ResponseProjection.Fields = []string{"id", "metadata.*"}
	if validateTestCapability(c) == nil {
		t.Fatal("wildcard metadata field accepted")
	}
}

func TestPEPWireAmendmentsFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/pep-wire-amendments.json")
	if err != nil {
		t.Fatal(err)
	}
	var c HttpCapability
	if err := json.Unmarshal(raw, &c); err != nil || validateTestCapability(c) != nil {
		t.Fatal("wire amendment fixture", err)
	}
	digest, err := HttpCapabilityContractDigest(c)
	if err != nil || digest != c.ContractDigest {
		t.Fatal("wire amendment contract fixture", digest, err)
	}
	stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}}
	digest, err = HttpCapabilityCatalogDigest("records", stage)
	if err != nil || digest != "sha256:3e5f524240d96ac21656f67d57b4138ee99d58ce7bd2df1563b97e1d59c115b3" {
		t.Fatal("wire amendment independent typed-catalog fixture", digest, err)
	}
}
