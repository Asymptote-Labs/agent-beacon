package config

import "testing"

func TestParseUserHooks(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		err      bool
	}{
		{in: "", want: ""},
		{in: " Auto ", want: "auto"},
		{in: "OFF", want: "off"},
		{in: "all", want: "all"},
		{in: " claude , Cursor,,codex ", want: "claude,cursor,codex"},
		// auto, all and off are a whole selection, never one entry of a list.
		{in: "claude,off", err: true},
		{in: "auto,cursor", err: true},
	} {
		got, err := ParseUserHooks(tc.in)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("ParseUserHooks(%q) = %q, %v; want %q, error %v", tc.in, got, err, tc.want, tc.err)
		}
	}
}

func TestUserHooksSelectionDefaultsToAuto(t *testing.T) {
	for _, tc := range []struct{ recorded, want string }{
		{"", "auto"},
		{"off", "off"},
		{"cursor", "cursor"},
		// A value --user-hooks would refuse reads as the default.
		{"claude,off", "auto"},
	} {
		if got := (Config{UserHooks: tc.recorded}).UserHooksSelection(); got != tc.want {
			t.Errorf("UserHooksSelection with %q = %q, want %q", tc.recorded, got, tc.want)
		}
	}
}
