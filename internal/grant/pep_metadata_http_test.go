package grant

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPEPMetadataHTTPCanonicalRoundTrip(t *testing.T) {
	const contract = "sha256:007d1e2394c628968848d85b0388d733e671f187b9fca196f5537388328b97a1"
	const catalog = "sha256:9a9243cd9a675331d91375969eeda7627dcef622d61a071a5084655dc9b91951"
	raw, err := os.ReadFile("testdata/data-conditions-escaping.json")
	if err != nil {
		t.Fatal(err)
	}
	typedGolden, err := os.ReadFile("testdata/data-conditions-escaping.catalog.json")
	if err != nil || digestBytes(typedGolden) != catalog {
		t.Fatal("independent typed byte fixture unavailable or changed", err)
	}
	for _, equivalent := range []bool{false, true} {
		var original HttpCapability
		if err := json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		if equivalent {
			original.DataConditions.Rules[0].Value = json.RawMessage(`"A \u0026 \u003cx\u003e \u2028 \u2029 \\u2028 \\u0026"`)
			original.DataConditions.Rules[2].DefaultValue = json.RawMessage(`"\u0026\u003c\u003e\u2028\u2029\\u2029"`)
			original.DataConditions.DenialResponse.Body = json.RawMessage(`{"z":9007199254740993,"nested":{"z":"\u003e","a":"\u003c"},"literal":"\\u2028","a":"\u0026\u003c\u003e\u2028\u2029"}`)
		}
		if err := validateTestCapability(original); err != nil {
			t.Fatal("escaping fixture is not a valid capability", err)
		}
		for _, escapeHTML := range []bool{true, false} {
			frame := ActiveHttpCapabilityCatalog{SchemaVersion: 1, ProviderID: "records", PepClientID: "fixture-pep", Generation: 1, CatalogDigest: catalog, Capabilities: []HttpCapability{original}}
			response := httptest.NewRecorder()
			encoder := json.NewEncoder(response)
			encoder.SetEscapeHTML(escapeHTML)
			if err := encoder.Encode(frame); err != nil {
				t.Fatal(err)
			}
			if escapeHTML && !bytes.Contains(response.Body.Bytes(), []byte(`\u0026`)) {
				t.Fatal("fixture failed to cross the HTML-escaping HTTP boundary")
			}
			var received ActiveHttpCapabilityCatalog
			if err := json.Unmarshal(response.Body.Bytes(), &received); err != nil {
				t.Fatal(err)
			}
			for _, c := range []HttpCapability{original, received.Capabilities[0]} {
				got, err := HttpCapabilityContractDigest(c)
				if err != nil || got != contract || c.ContractDigest != contract {
					t.Fatalf("contract changed across raw/HTTP spelling: %s %v", got, err)
				}
				stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}, CatalogDigest: catalog}
				got, err = HttpCapabilityCatalogDigest("records", stage)
				if err != nil || got != catalog {
					t.Fatalf("catalog changed across raw/HTTP spelling: %s %v", got, err)
				}
				encoded, err := generationJSON("records", stage)
				if err != nil || !bytes.Equal([]byte(encoded), typedGolden) {
					t.Fatal("typed JSON bytes differ from independent protocol fixture", err)
				}
			}
			body := received.Capabilities[0].DataConditions.DenialResponse.Body
			if !bytes.Contains(body, []byte(`9007199254740993`)) || !bytes.Contains(body, []byte(`"literal":"\\u2028"`)) {
				t.Fatal("large integer or literal backslash-u was coerced", string(body))
			}
		}
	}
}

func TestPEPMetadataHTTPLegacyPinStability(t *testing.T) {
	var vectors []struct {
		Generation    canonicalGeneration `json:"generation"`
		CatalogDigest string              `json:"catalogDigest"`
	}
	raw, err := os.ReadFile("testdata/organization-context-vectors.json")
	if err != nil || json.Unmarshal(raw, &vectors) != nil {
		t.Fatal("legacy independent vectors unavailable", err)
	}
	for _, vector := range vectors {
		for _, escapeHTML := range []bool{true, false} {
			frame := ActiveHttpCapabilityCatalog{SchemaVersion: vector.Generation.SchemaVersion, ProviderID: vector.Generation.ProviderID, Generation: vector.Generation.Generation, CatalogDigest: vector.CatalogDigest, Capabilities: vector.Generation.Capabilities}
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
			stage := StageHttpCapabilityGeneration{SchemaVersion: received.SchemaVersion, Generation: received.Generation, Capabilities: received.Capabilities}
			got, err := HttpCapabilityCatalogDigest(received.ProviderID, stage)
			if err != nil || got != vector.CatalogDigest {
				t.Fatal("legacy catalog pin changed", got, vector.CatalogDigest, err)
			}
			for _, c := range received.Capabilities {
				got, err := HttpCapabilityContractDigest(c)
				if err != nil || got != c.ContractDigest || c.DataConditions != nil || c.Request.FieldConstraints != nil || c.Request.ScopeBinding != nil {
					t.Fatal("legacy contract or omission changed", err)
				}
			}
		}
	}
}
