package grant

import (
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"
)

func fieldVisibilityWireCapability() HttpCapability {
	action := "directory.read"
	items := "/items"
	return HttpCapability{CapabilityID: "directory.list", Version: 1, Enabled: true, AccessMode: "authorized", Method: "GET", PathTemplate: "/directory", ActionID: &action,
		Resource:            &HttpCapabilityResource{ResourceType: "person", ID: HttpResourceExtractor{Kind: "constant", Value: "directory"}},
		Query:               HttpQueryPolicy{Mode: "exact", Parameters: []HttpQueryParameter{{Name: "fields", Format: "text", MaxBytes: 512}}},
		Request:             HttpRequestPolicy{Body: "none", ForwardHeaders: []string{}, Authorization: "service-token"},
		Response:            HttpResponsePolicy{MaxBytes: 65536, ForwardHeaders: []string{"content-type"}, Redirects: "deny", ErrorStatuses: []int{400, 404}},
		OrganizationContext: "optional",
		ResponseProjection:  &HttpResponseProjectionPolicy{ListItemsPointer: &items, Fields: []string{"contact", "id"}, EnvelopeFields: []string{"items", "total"}, QueryParameter: "fields", FieldVisibility: []HttpFieldVisibility{{Field: "contact", PublicField: "flags.public", SubjectField: "identity.subject"}}},
	}
}

// Optional output exports real typed bytes; the same source runs in the stdlib-only engine matrix.
func TestPEPFieldVisibilityTypedWire(t *testing.T) {
	c := fieldVisibilityWireCapability()
	var err error
	c.ContractDigest, err = HttpCapabilityContractDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{c}}
	stage.CatalogDigest, err = HttpCapabilityCatalogDigest("directory", stage)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC()
	if value := os.Getenv("GRANT_FIELD_VISIBILITY_TIME"); value != "" {
		issued, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			t.Fatal(err)
		}
	}
	frame := ActiveHttpCapabilityCatalog{AuthorizationMode: "user", PEPPolicyRevision: 1, SchemaVersion: 1, ProviderID: "directory", PepClientID: "directory-pep", Generation: 1, CatalogDigest: stage.CatalogDigest, Capabilities: stage.Capabilities, IssuedAt: issued.Format(time.RFC3339Nano), ExpiresAt: issued.Add(2 * time.Hour).Format(time.RFC3339Nano)}
	wire, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	var received ActiveHttpCapabilityCatalog
	if err = json.Unmarshal(wire, &received); err != nil {
		t.Fatal(err)
	}
	digest, err := HttpCapabilityCatalogDigest(received.ProviderID, StageHttpCapabilityGeneration{SchemaVersion: received.SchemaVersion, Generation: received.Generation, Capabilities: received.Capabilities})
	if err != nil || digest != frame.CatalogDigest {
		t.Fatal("typed wire changed catalog digest", digest, err)
	}
	if path := os.Getenv("GRANT_FIELD_VISIBILITY_WIRE"); path != "" {
		if err = os.WriteFile(path, append(wire, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("toolchain=%s GOEXPERIMENT=%s provider=%s pep=%s contract=%s catalog=%s wire=%s", runtime.Version(), os.Getenv("GOEXPERIMENT"), frame.ProviderID, frame.PepClientID, c.ContractDigest, frame.CatalogDigest, digestBytes(wire))
}
