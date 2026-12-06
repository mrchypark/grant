package grant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func dataConditionsCapability(t *testing.T) HttpCapability {
	t.Helper()
	c := nativeMembershipCapability(t)
	c.Query.Parameters = append(c.Query.Parameters[:4], append([]HttpQueryParameter{{Name: "plantId", Format: "text", MaxBytes: 256}}, c.Query.Parameters[4:]...)...)
	c.DataConditions = &HttpDataConditionsPolicy{FilterParameter: "filter", MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []HttpDataConditionRule{
		{Field: "visible", Operator: "eq", Source: "literal", Value: json.RawMessage(`false`)},
		{Field: "publishAt", Operator: "lte", Source: "requestTime", Format: "utcMillis"},
		{Field: "plant", Operator: "eq", Source: "query", Parameter: "plantId", DefaultValue: json.RawMessage(`""`)},
	}, DenialResponse: &HttpDataConditionDenialResponse{Status: 404, Body: json.RawMessage(`{"code":404,"message":"not found"}`)}}
	return c
}

func TestDataConditionsMetadataMappedQueryAdmission(t *testing.T) {
	c := dataConditionsCapability(t)
	if err := validateTestCapability(c); err != nil {
		t.Fatal("explicit plantId criterion role", err)
	}
	c.RecordScope.ContextParameters = []string{"plantId"}
	if validateTestCapability(c) == nil {
		t.Fatal("blanket native context admission was relaxed")
	}
	c = dataConditionsCapability(t)
	c.DataConditions = nil
	if validateTestCapability(c) == nil {
		t.Fatal("unmapped ordinary query parameter admitted")
	}
	for name, change := range map[string]func(*HttpCapability){
		"required source":      func(c *HttpCapability) { c.Query.Parameters[4].Required = true },
		"repeated source":      func(c *HttpCapability) { c.Query.Parameters[4].Repeated = true },
		"unbounded source":     func(c *HttpCapability) { c.Query.Parameters[4].MaxBytes = 0 },
		"wrong scalar source":  func(c *HttpCapability) { c.Query.Parameters[4].Format = "asciiToken" },
		"carrier source":       func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "_ids" },
		"filter source":        func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "filter" },
		"sort source":          func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "sort" },
		"page source":          func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "page" },
		"projection source":    func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "fields" },
		"unknown source":       func(c *HttpCapability) { c.DataConditions.Rules[2].Parameter = "other" },
		"nested field":         func(c *HttpCapability) { c.DataConditions.Rules[0].Field = "profile.visible" },
		"numeric literal":      func(c *HttpCapability) { c.DataConditions.Rules[0].Value = json.RawMessage(`1`) },
		"array literal":        func(c *HttpCapability) { c.DataConditions.Rules[0].Value = json.RawMessage(`[]`) },
		"bool ordering":        func(c *HttpCapability) { c.DataConditions.Rules[0].Operator = "lt" },
		"bool query default":   func(c *HttpCapability) { c.DataConditions.Rules[2].DefaultValue = json.RawMessage(`false`) },
		"date interpreter":     func(c *HttpCapability) { c.DataConditions.Rules[1].Format = "parseDate" },
		"mixed sources":        func(c *HttpCapability) { c.DataConditions.Rules[1].Value = json.RawMessage(`"fixed"`) },
		"zero bytes":           func(c *HttpCapability) { c.DataConditions.MaxFilterBytes = 0 },
		"expression overflow":  func(c *HttpCapability) { c.DataConditions.MaxExpressions = 201 },
		"too many rules":       func(c *HttpCapability) { c.DataConditions.MaxExpressions = 2 },
		"wrong scoped filter":  func(c *HttpCapability) { c.DataConditions.FilterParameter = "other" },
		"new scoped allowlist": func(c *HttpCapability) { c.DataConditions.AllowedFields = []string{"other"} },
		"unsafe denial status": func(c *HttpCapability) { c.DataConditions.DenialResponse.Status = 200 },
		"duplicate denial body": func(c *HttpCapability) {
			c.DataConditions.DenialResponse.Body = json.RawMessage(`{"code":404,"code":403}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := dataConditionsCapability(t)
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe or unsupported data metadata admitted")
			}
		})
	}
	c = dataConditionsCapability(t)
	c.DataConditions.AllowedFields = c.RecordScope.AllowedFields
	if err := validateTestCapability(c); err != nil {
		t.Fatal("identical scoped client allowlist", err)
	}
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField, c.ResponseProjection.QueryParameter = "", "fields"
	c.DataConditions.AllowedFields = []string{"id", "name"}
	c.Query.Parameters = c.Query.Parameters[:len(c.Query.Parameters)-1]
	if err := validateTestCapability(c); err != nil {
		t.Fatal("explicit unscoped filter/projection/page/source roles", err)
	}
	c.Query.Parameters = append(c.Query.Parameters, HttpQueryParameter{Name: "sort", Format: "text", MaxBytes: 256})
	if validateTestCapability(c) == nil {
		t.Fatal("unscoped signed sort role was invented")
	}
}

func TestDataConditionsMetadataRawWireAndDigests(t *testing.T) {
	c := dataConditionsCapability(t)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"dataConditions":{"filterParameter":"filter","maxFilterBytes":3500,"maxExpressions":200,"rules":[{"field":"visible","operator":"eq","source":"literal","value":false}`)) || !bytes.Contains(raw, []byte(`"parameter":"plantId","defaultValue":""`)) || bytes.Index(raw, []byte(`"dataConditions"`)) < bytes.Index(raw, []byte(`"responseProjection"`)) {
		t.Fatal("raw scalar value, omission or typed field order changed", string(raw))
	}
	var decoded HttpCapability
	if err := json.Unmarshal(raw, &decoded); err != nil || validateTestCapability(decoded) != nil || string(decoded.DataConditions.Rules[0].Value) != "false" || string(decoded.DataConditions.Rules[2].DefaultValue) != `""` {
		t.Fatal("raw scalar roundtrip changed", err)
	}
	for _, pair := range [][2]string{
		{`"dataConditions":`, `"DataConditions":`},
		{`"maxExpressions":200,"rules":`, `"maxExpressions":null,"rules":`},
		{`"value":false`, `"Value":false`},
		{`"value":false`, `"value":false,"value":true`},
		{`"defaultValue":""`, `"defaultValue":null`},
		{`"field":"visible"`, `"unknown":"visible"`},
	} {
		var bad HttpCapability
		wire := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(raw, wire) || json.Unmarshal(wire, &bad) == nil {
			t.Fatal("unsafe data metadata wire admitted", pair[1])
		}
	}
	before, _ := HttpCapabilityContractDigest(c)
	c.DataConditions.Rules[0].Value = json.RawMessage(`true`)
	after, _ := HttpCapabilityContractDigest(c)
	if before == after {
		t.Fatal("data rule value not digest-bound")
	}
	legacy := nativeMembershipCapability(t)
	raw, _ = json.Marshal(legacy)
	if strings.Contains(string(raw), "dataConditions") {
		t.Fatal("omitted criteria changed READ bytes")
	}
}
