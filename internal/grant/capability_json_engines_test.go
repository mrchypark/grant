package grant

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestCatalogJSONEngineBytes(t *testing.T) {
	for _, tc := range []struct{ name, contract, catalog string }{
		{"native-query-membership", "sha256:498878a040cf07273fdb15ad30e1eb03a0fd75af554e6bcfba9acbbff8702e60", "sha256:f550cc6cfc72e1ad709334196b9170b7eb60dcc434c7daa0e2b2149d2cd3b5ef"},
		{"data-conditions-escaping", "sha256:007d1e2394c628968848d85b0388d733e671f187b9fca196f5537388328b97a1", "sha256:9a9243cd9a675331d91375969eeda7627dcef622d61a071a5084655dc9b91951"},
		{"pep-wire-amendments", "sha256:28ac761fdbf8de09e56f179e4461ddc773155176bf2d00c7f919578da37dedf7", "sha256:3e5f524240d96ac21656f67d57b4138ee99d58ce7bd2df1563b97e1d59c115b3"},
		{"pep-mutation-lookup-denial", "sha256:2ec8c8bd6e6986db93b368cdd53d819fc15205b65bf7222d9084e8e292850fc8", "sha256:9218db04f6f1e2a2147c45800bb4fe44613252cc322925288b59a1385ed12ad8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var original HttpCapability
			if err := json.Unmarshal(raw, &original); err != nil {
				t.Fatal(err)
			}
			for _, escapeHTML := range []bool{false, true} {
				frame := ActiveHttpCapabilityCatalog{SchemaVersion: 1, ProviderID: "records", Generation: 1, CatalogDigest: tc.catalog, Capabilities: []HttpCapability{original}}
				var wire bytes.Buffer
				encoder := json.NewEncoder(&wire)
				encoder.SetEscapeHTML(escapeHTML)
				if err := encoder.Encode(frame); err != nil {
					t.Fatal(err)
				}
				var received ActiveHttpCapabilityCatalog
				if err := json.Unmarshal(wire.Bytes(), &received); err != nil {
					t.Fatal(err)
				}
				c := received.Capabilities[0]
				contract, err := HttpCapabilityContractDigest(c)
				if err != nil || contract != tc.contract {
					t.Fatal("cross-engine contract pin changed", contract, err)
				}
				stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}}
				catalog, err := HttpCapabilityCatalogDigest("records", stage)
				if err != nil || catalog != tc.catalog {
					t.Fatal("cross-engine typed catalog pin changed", catalog, err)
				}
				if tc.name == "data-conditions-escaping" {
					golden, err := os.ReadFile("testdata/data-conditions-escaping.catalog.json")
					if err != nil {
						t.Fatal(err)
					}
					encoded, err := generationJSON("records", stage)
					if err != nil || !bytes.Equal([]byte(encoded), golden) {
						t.Fatal("independent typed byte fixture changed", err)
					}
				}
			}
		})
	}
}

func TestCatalogJSONEngineLegacyPins(t *testing.T) {
	var vectors []struct {
		Generation    canonicalGeneration `json:"generation"`
		CatalogDigest string              `json:"catalogDigest"`
	}
	raw, err := os.ReadFile("testdata/organization-context-vectors.json")
	if err != nil || json.Unmarshal(raw, &vectors) != nil {
		t.Fatal("independent legacy vectors unavailable", err)
	}
	for _, vector := range vectors {
		stage := StageHttpCapabilityGeneration{SchemaVersion: vector.Generation.SchemaVersion, Generation: vector.Generation.Generation, Capabilities: vector.Generation.Capabilities}
		digest, err := HttpCapabilityCatalogDigest(vector.Generation.ProviderID, stage)
		if err != nil || digest != vector.CatalogDigest {
			t.Fatal("legacy typed pin changed", digest, err)
		}
		for _, c := range stage.Capabilities {
			digest, err := HttpCapabilityContractDigest(c)
			if err != nil || digest != c.ContractDigest {
				t.Fatal("legacy contract pin changed", digest, err)
			}
		}
	}
}
func TestPEPMetadataRawStableSeparatorProtocol(t *testing.T) {
	const input = `{"z":9007199254740993,"value":"&<>\u2028\u2029","literal":"\\u2028"}`
	const expected = `{"literal":"\\u2028","value":"&<>\u2028\u2029","z":9007199254740993}`
	for _, raw := range []string{input, jsonUTF8Separators(input)} {
		got, err := canonicalMetadataRaw(json.RawMessage(raw))
		if err != nil || string(got) != expected {
			t.Fatalf("new raw protocol must explicitly escape separators before outer encoding: %s %v", got, err)
		}
	}
	rule := HttpDataConditionRule{Field: "label", Operator: "eq", Source: "literal", Value: json.RawMessage(`"&<>\u2028\u2029\\u2028"`)}
	const wantRule = `{"field":"label","operator":"eq","source":"literal","value":"&<>\u2028\u2029\\u2028"}`
	direct, err := rule.MarshalJSON()
	if err != nil || string(direct) != wantRule {
		t.Fatal("rule codec delegates separator choice to outer JSON implementation", string(direct), err)
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(rule); err != nil || encoded.String() != wantRule+"\n" {
		t.Fatal("outer JSON implementation changed explicit protocol bytes", encoded.String(), err)
	}
}
