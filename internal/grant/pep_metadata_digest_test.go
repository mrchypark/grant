package grant

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPEPMetadataIndependentDigestFixtures(t *testing.T) {
	for _, tc := range []struct{ name, contract, catalog string }{
		{"pep-mutation", "sha256:79855b10f8edcd228b36cc2e813f7017c2f9886bd14a8ca6f6e5c2bcba00b859", "sha256:6513b96bab1aebf518a9e96d6d8896197e813a8c7d302de63e2ff24af154b53a"},
		{"data-conditions", "sha256:00086cb642a3ef36439e62b84887d6009bee514a2902fc8d6ff619fb7cd97cef", "sha256:89ed011cf247444d6e1f74505c7cd536b4b2e494ef08d25d2095401e8f14d292"},
		{"pep-mutation-lookup-denial", "sha256:2ec8c8bd6e6986db93b368cdd53d819fc15205b65bf7222d9084e8e292850fc8", "sha256:9218db04f6f1e2a2147c45800bb4fe44613252cc322925288b59a1385ed12ad8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var c HttpCapability
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			contract, err := HttpCapabilityContractDigest(c)
			if err != nil || contract != tc.contract || c.ContractDigest != tc.contract {
				t.Fatalf("independent contract digest mismatch: %s %v", contract, err)
			}
			stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}, CatalogDigest: tc.catalog}
			catalog, err := HttpCapabilityCatalogDigest("records", stage)
			if err != nil || catalog != tc.catalog {
				t.Fatalf("independent typed catalog digest mismatch: %s %v", catalog, err)
			}
			if err := validateGeneration("records", stage); err != nil {
				t.Fatal(err)
			}
		})
	}
}
