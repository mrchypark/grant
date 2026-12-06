package grant

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func visibilityCapability(t *testing.T) HttpCapability {
	c := nativeMembershipCapability(t)
	c.RecordScope = nil
	c.Query.Parameters = c.Query.Parameters[:1]
	c.Request.Authorization = "service-token"
	c.ResponseProjection.InternalScopeField = ""
	c.ResponseProjection.QueryParameter = "fields"
	c.ResponseProjection.Fields = []string{"contact", "id"}
	c.ResponseProjection.FieldVisibility = []HttpFieldVisibility{{Field: "contact", PublicField: "flags.public", SubjectField: "identity.subject"}}
	return c
}

func TestFieldVisibilityMetadataAdmission(t *testing.T) {
	c := visibilityCapability(t)
	if err := validateTestCapability(c); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(c.ResponseProjection.Fields, "flags.public") || slices.Contains(c.ResponseProjection.Fields, "identity.subject") {
		t.Fatal("helper fields became public")
	}
	c.Request.Authorization = "service-token"
	if err := validateTestCapability(c); err != nil {
		t.Fatal("existing technical read neighbor", err)
	}
	for name, change := range map[string]func(*HttpCapability){
		"forward user not needed": func(c *HttpCapability) { c.Request.Authorization = "forward-user" },
		"write":                   func(c *HttpCapability) { c.Method = "POST" },
		"undeclared target":       func(c *HttpCapability) { c.ResponseProjection.FieldVisibility[0].Field = "other" },
		"implicit child":          func(c *HttpCapability) { c.ResponseProjection.FieldVisibility[0].Field = "contact.value" },
		"allowed parent bypass": func(c *HttpCapability) {
			c.ResponseProjection.Fields = []string{"contact", "contact.value", "id"}
			c.ResponseProjection.FieldVisibility[0].Field = "contact.value"
		},
		"allowed child bypass": func(c *HttpCapability) { c.ResponseProjection.Fields = []string{"contact", "contact.value", "id"} },
		"wildcard helper":      func(c *HttpCapability) { c.ResponseProjection.FieldVisibility[0].PublicField = "flags.*" },
		"empty subject path":   func(c *HttpCapability) { c.ResponseProjection.FieldVisibility[0].SubjectField = "" },
		"deep helper": func(c *HttpCapability) {
			c.ResponseProjection.FieldVisibility[0].SubjectField = strings.Repeat("a.", 16) + "id"
		},
		"long helper": func(c *HttpCapability) {
			c.ResponseProjection.FieldVisibility[0].PublicField = strings.Repeat("a", 513)
		},
		"duplicate target": func(c *HttpCapability) {
			c.ResponseProjection.FieldVisibility = append(c.ResponseProjection.FieldVisibility, c.ResponseProjection.FieldVisibility[0])
		},
		"overflow":    func(c *HttpCapability) { c.ResponseProjection.FieldVisibility = make([]HttpFieldVisibility, 65) },
		"data bypass": func(c *HttpCapability) { c.DataConditions = &HttpDataConditionsPolicy{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := visibilityCapability(t)
			change(&c)
			if validateTestCapability(c) == nil {
				t.Fatal("unsafe visibility metadata accepted")
			}
		})
	}
}

func TestFieldVisibilityStrictWireAndDigest(t *testing.T) {
	c := visibilityCapability(t)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"queryParameter":"fields","fieldVisibility":[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]`)) {
		t.Fatal("typed field order", string(raw))
	}
	var decoded HttpCapability
	if err := json.Unmarshal(raw, &decoded); err != nil || validateTestCapability(decoded) != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{`"fieldVisibility":[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]`, `"fieldVisibility":[]`},
		{`"fieldVisibility":[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]`, `"fieldVisibility":null`},
		{`"fieldVisibility":`, `"FieldVisibility":`},
		{`"publicField":"flags.public"`, `"PublicField":"flags.public"`},
		{`"subjectField":"identity.subject"`, `"subjectField":null`},
		{`"field":"contact"`, `"field":"contact","field":"id"`},
		{`"publicField":"flags.public"`, `"unknown":"flags.public"`},
	} {
		wire := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		var bad HttpCapability
		if bytes.Equal(raw, wire) || json.Unmarshal(wire, &bad) == nil {
			t.Fatal("ambiguous visibility wire accepted", pair[1])
		}
	}
	before, _ := HttpCapabilityContractDigest(c)
	c.ResponseProjection.FieldVisibility[0].SubjectField = "identity.other"
	after, _ := HttpCapabilityContractDigest(c)
	if before == after {
		t.Fatal("visibility not digest-bound")
	}
}

func TestFieldVisibilityNativeWireAdmission(t *testing.T) {
	if err := validateTestCapability(fieldVisibilityWireCapability()); err != nil {
		t.Fatal(err)
	}
}
