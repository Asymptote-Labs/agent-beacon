package asymptoteobserve

import "errors"

// Envelope is the raw, language-neutral trace input shape.
type Envelope struct {
	Vendor        string                 `json:"vendor"`
	SchemaVersion string                 `json:"schema_version"`
	Origin        Origin                 `json:"origin"`
	Harness       HarnessInfo            `json:"harness"`
	Session       *SessionInfo           `json:"session,omitempty"`
	Run           *RunInfo               `json:"run,omitempty"`
	Raw           map[string]interface{} `json:"raw,omitempty"`
}

func NewEnvelope(origin Origin, harness HarnessInfo, raw map[string]interface{}) Envelope {
	return Envelope{
		Vendor:        Vendor,
		SchemaVersion: SchemaVersion,
		Origin:        origin,
		Harness:       harness,
		Raw:           raw,
	}
}

func (e Envelope) Validate() error {
	if e.Vendor != Vendor {
		return errors.New("vendor must be beacon")
	}
	if e.SchemaVersion == "" {
		return errors.New("schema_version is required")
	}
	if e.Harness.Name == "" {
		return errors.New("harness.name is required")
	}
	if e.Origin != "" {
		switch e.Origin {
		case OriginLocal, OriginCloud, OriginCI:
		default:
			return errors.New("origin must be local, cloud, or ci")
		}
	}
	return nil
}
