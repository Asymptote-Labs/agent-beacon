package asymptoteobserve

import (
	"encoding/json"
	"strings"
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
		if got := CanonicalToolArguments(args, nil); got != want {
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
		if got := CanonicalToolArguments(args, nil); got != want {
			t.Errorf("CanonicalToolArguments(%q) = %q, want %q", args, got, want)
		}
	}
	if got := CanonicalToolArguments(nil, nil); got != "" {
		t.Errorf("nil arguments = %q", got)
	}
}

// The value function sees every string value and no member name, and the caller's arguments are
// left as they were.
func TestCanonicalToolArgumentsMapsValuesOnly(t *testing.T) {
	args := map[string]interface{}{"name": "v", "list": []interface{}{"w", 1.0, map[string]interface{}{"inner": "x"}}}
	got := CanonicalToolArguments(args, strings.ToUpper)
	if want := `{"list":["W",1,{"inner":"X"}],"name":"V"}`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if args["name"] != "v" || args["list"].([]interface{})[2].(map[string]interface{})["inner"] != "x" {
		t.Errorf("the caller's arguments changed: %v", args)
	}
	if got := CanonicalToolArguments(" free text ", strings.ToUpper); got != "FREE TEXT" {
		t.Errorf("free text = %q", got)
	}
}
