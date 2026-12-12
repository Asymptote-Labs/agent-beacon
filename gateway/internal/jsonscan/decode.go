package jsonscan

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
)

// DecodeOptions are encoding/json's (v1) semantics, the ones every gateway decode of a client's
// JSON uses: member names match struct fields case-insensitively, duplicate names are allowed (the
// last wins) and invalid UTF-8 is replaced rather than rejected. Bodies come from clients, and a
// lenient decoder sees what a lenient provider would. The one v1 behavior left out is legacy error
// reporting, which validates a value in full again before every nested decode (each byte is
// scanned once per nesting level) and keeps decoding past a type error; any error fails the whole
// decode here, so dropping it changes nothing but cost.
var DecodeOptions = json.JoinOptions(jsonv1.DefaultOptionsV1(), jsonv1.ReportErrorsWithLegacySemantics(false))

// DecodeEach decodes each member of the object b into v under DecodeOptions, as far as it decodes,
// ignoring those that do not: the members a payload that failed to decode named before it failed,
// or beside the one that failed, still name its call.
func DecodeEach(b []byte, v any) {
	_ = Object(b, func(name string, value []byte) error {
		member, _ := jsontext.AppendQuote([]byte{'{'}, name)
		_ = json.Unmarshal(append(append(append(member, ':'), value...), '}'), v, DecodeOptions)
		return nil
	})
}
