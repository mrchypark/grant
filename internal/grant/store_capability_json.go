package grant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

func (h HttpQueryPolicy) MarshalJSON() ([]byte, error) {
	if h.Mode == "none" {
		return []byte(`{"mode":"none"}`), nil
	}
	return json.Marshal(struct {
		Mode       string               `json:"mode"`
		Parameters []HttpQueryParameter `json:"parameters"`
	}{h.Mode, h.Parameters})
}
func (h *HttpQueryPolicy) UnmarshalJSON(b []byte) error {
	var obj map[string]json.RawMessage
	if e := json.Unmarshal(b, &obj); e != nil {
		return e
	}
	if e := json.Unmarshal(obj["mode"], &h.Mode); e != nil {
		return e
	}
	if h.Mode == "none" {
		if len(obj) != 1 {
			return fmt.Errorf("none query policy contains unknown fields")
		}
		h.Parameters = nil
		return nil
	}
	if h.Mode != "exact" || len(obj) != 2 || obj["parameters"] == nil {
		return fmt.Errorf("invalid query policy")
	}
	d := json.NewDecoder(bytes.NewReader(obj["parameters"]))
	d.DisallowUnknownFields()
	return d.Decode(&h.Parameters)
}
func (h HttpResourceExtractor) MarshalJSON() ([]byte, error) {
	switch h.Kind {
	case "pathSegment", "queryScalar":
		return json.Marshal(struct {
			Kind   string `json:"kind"`
			Name   string `json:"name"`
			Format string `json:"format"`
		}{h.Kind, h.Name, h.Format})
	case "jsonPointer":
		return json.Marshal(struct {
			Kind    string `json:"kind"`
			Pointer string `json:"pointer"`
			Format  string `json:"format"`
		}{h.Kind, h.Pointer, h.Format})
	case "constant":
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}{h.Kind, h.Value})
	}
	return nil, fmt.Errorf("invalid extractor")
}
func (h *HttpResourceExtractor) UnmarshalJSON(b []byte) error {
	type plain HttpResourceExtractor
	var p plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(&p); e != nil {
		return e
	}
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	switch p.Kind {
	case "pathSegment", "queryScalar":
		if len(m) != 3 || m["name"] == nil || m["format"] == nil {
			return fmt.Errorf("invalid scalar extractor")
		}
	case "jsonPointer":
		if len(m) != 3 || m["pointer"] == nil || m["format"] == nil {
			return fmt.Errorf("invalid pointer extractor")
		}
	case "constant":
		if len(m) != 2 || m["value"] == nil {
			return fmt.Errorf("invalid constant extractor")
		}
	default:
		return fmt.Errorf("invalid extractor kind")
	}
	*h = HttpResourceExtractor(p)
	return nil
}
func HttpCapabilityContractDigest(c HttpCapability) (string, error) {
	v, e := canonicalJSON(c, "contractDigest")
	if e != nil {
		return "", e
	}
	return digestBytes([]byte(v)), nil
}

type canonicalGeneration struct {
	SchemaVersion     uint64                 `json:"schemaVersion"`
	ProviderID        string                 `json:"providerId"`
	Generation        uint64                 `json:"generation"`
	Capabilities      []HttpCapability       `json:"capabilities"`
	ResponseResources []HttpResponseResource `json:"responseResources,omitempty"`
}

func generationJSON(provider string, c StageHttpCapabilityGeneration) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	e := enc.Encode(canonicalGeneration{c.SchemaVersion, provider, c.Generation, c.Capabilities, c.ResponseResources})
	return strings.TrimSuffix(b.String(), "\n"), e
}
func HttpCapabilityCatalogDigest(provider string, c StageHttpCapabilityGeneration) (string, error) {
	b, e := generationJSON(provider, c)
	return digestBytes([]byte(b)), e
}
func canonicalMetadataRaw(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if !utf8.Valid(raw) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("metadata scalar/body must be non-null valid UTF-8 JSON")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, err
	}
	value, err := canonicalJSON(raw, "")
	if err != nil {
		return nil, err
	}
	// RawMessage must specify separator bytes before the outer JSON v1/v2 encoder.
	value = strings.NewReplacer("\u2028", `\u2028`, "\u2029", `\u2029`).Replace(value)
	return json.RawMessage(value), nil
}

func marshalMetadataPolicy(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(out.String(), "\n")), nil
}

func (p HttpDataConditionRule) MarshalJSON() ([]byte, error) {
	type plain HttpDataConditionRule
	var err error
	p.Value, err = canonicalMetadataRaw(p.Value)
	if err != nil {
		return nil, err
	}
	p.DefaultValue, err = canonicalMetadataRaw(p.DefaultValue)
	if err != nil {
		return nil, err
	}
	return marshalMetadataPolicy(plain(p))
}

func (p HttpDataConditionDenialResponse) MarshalJSON() ([]byte, error) {
	type plain HttpDataConditionDenialResponse
	var err error
	p.Body, err = canonicalMetadataRaw(p.Body)
	if err != nil {
		return nil, err
	}
	return marshalMetadataPolicy(plain(p))
}

func rejectDuplicateJSONKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func() error
	value = func() error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return fmt.Errorf("duplicate JSON key")
				}
				seen[s] = true
				if e = value(); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e = value(); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("invalid JSON delimiter")
		}
		_, e = d.Token()
		return e
	}
	if e := value(); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}
