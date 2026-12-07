package asymptoteobserve

import (
	"encoding/json"
	"testing"
)

// One call reads the same whichever form a capture path kept its arguments in: the JSON text the
// model wrote, the object a hook decoded, or the object a reader decoded with json.Number.
func TestCanonicalToolArgumentsReadsEveryFormAlike(t *testing.T) {
	const want = `{"cmd":"echo k > ~/.ssh/authorized_keys && id","n":10,"opts":{"a":true,"b":null}}`
	for name, args := range map[string]interface{}{
		"model's text": ` {"opts": {"b": null, "a": true}, "n": 10.0,
			"cmd": "echo k > ~/.ssh/authorized_keys && id"} `,
		"escaped text": `{"cmd":"echo k \u003e ~/.ssh/authorized_keys \u0026\u0026 id","n":1e1,"opts":{"a":true,"b":null}}`,
		"object": map[string]interface{}{
			"cmd": "echo k > ~/.ssh/authorized_keys && id", "n": float64(10),
			"opts": map[string]interface{}{"a": true, "b": nil},
		},
		"object with json.Number": map[string]interface{}{
			"cmd": "echo k > ~/.ssh/authorized_keys && id", "n": json.Number("10.0"),
			"opts": map[string]interface{}{"a": true, "b": nil},
		},
	} {
		if got := CanonicalToolArguments(args); got != want {
			t.Errorf("%s: %q\nwant %q", name, got, want)
		}
	}
}

func TestCanonicalToolArgumentsKeepsWhatIsNotAnObject(t *testing.T) {
	for args, want := range map[interface{}]string{
		"  SELECT 1; --\n":            "SELECT 1; --",
		`"SELECT 1"`:                  "SELECT 1",
		`{"query":"SELECT 1...[trunc`: `{"query":"SELECT 1...[trunc`,
		"null":                        "",
		"   ":                         "",
		`[1,"a"]`:                     `[1,"a"]`,
	} {
		if got := CanonicalToolArguments(args); got != want {
			t.Errorf("CanonicalToolArguments(%q) = %q, want %q", args, got, want)
		}
	}
	if got := CanonicalToolArguments(nil); got != "" {
		t.Errorf("nil arguments = %q", got)
	}
}
