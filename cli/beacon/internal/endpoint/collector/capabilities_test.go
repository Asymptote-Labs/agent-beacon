package collector

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// baselineSettings are the settings the config gives its components when the collector can take
// nothing optional. CheckComponents accepts any collector that lists every component the config
// names -- for a minimal config the oldest is the first with loopback_host -- and a collector
// refuses the whole config for one setting it does not know, so a setting belongs here only if
// every collector with the component it is under knows it. Anything newer is a field of
// capabilities, with its settings in capabilitySettings.
var baselineSettings = setOf(append(append([]string{
	"receivers.otlp.protocols.grpc.endpoint",
	"receivers.otlp.protocols.grpc.max_recv_msg_size_mib",
	"receivers.otlp.protocols.http.endpoint",
	"receivers.otlp.protocols.http.include_metadata",
	"receivers.otlp.protocols.http.auth.authenticator",
	"processors.memory_limiter.check_interval",
	"processors.memory_limiter.limit_mib",
	"processors.batch.timeout",
	"processors.batch.send_batch_size",
	"processors.claude_api_body",
	"processors.claude_api_body.capture_model_context",
	"processors.beacon_privacy",
	"processors.beacon_forward_filter.harnesses",
	"exporters.beaconjson.path",
	"exporters.beaconjson.max_event_bytes",
	"exporters.beaconjson.rotate_bytes",
	"exporters.beaconjson.redact_secrets",
	"exporters.beaconjson.include_runtime_metrics",
	"exporters.beaconjson.include_codex_spans",
	"exporters.beaconjson.capture_model_context",
	"exporters.splunk_hec.token",
	"exporters.splunk_hec.endpoint",
	"exporters.splunk_hec.source",
	"exporters.splunk_hec.sourcetype",
	"exporters.splunk_hec.index",
	"exporters.splunk_hec.tls.insecure_skip_verify",
	"exporters.splunk_hec.tls.ca_file",
	"exporters.falcon_hec.token",
	"exporters.falcon_hec.endpoint",
	"exporters.falcon_hec.include_runtime_metrics",
	"exporters.falcon_hec.include_codex_spans",
	"exporters.falcon_hec.capture_model_context",
	"exporters.falcon_hec.source",
	"exporters.falcon_hec.sourcetype",
	"exporters.falcon_hec.index",
	"exporters.falcon_hec.insecure_skip_verify",
	"exporters.falcon_hec.ca_file",
	"extensions.health_check.endpoint",
	"extensions.loopback_host",
	"extensions.beacon_ingest.log_path",
	"extensions.beacon_ingest.rotate_bytes",
}, forwardExporterSettings("otlp")...), forwardExporterSettings("otlphttp")...)...)

// forwardExporterSettings are the settings the OTLP forward's exporter takes, under exporter type
// kind, which every collector that lists that type knows.
func forwardExporterSettings(kind string) []string {
	settings := []string{
		"endpoint", "headers", "timeout",
		"sending_queue.enabled", "sending_queue.num_consumers", "sending_queue.queue_size",
		"retry_on_failure.enabled", "retry_on_failure.max_elapsed_time",
		"tls.insecure", "tls.insecure_skip_verify", "tls.ca_file",
	}
	for i, setting := range settings {
		settings[i] = "exporters." + kind + "/forward." + setting
	}
	return settings
}

// capabilitySettings are the settings each field of capabilities adds, by field name.
var capabilitySettings = map[string]map[string]bool{
	"PeerAttribution": setOf(
		"receivers.beacon_otlp_http.endpoint",
		"receivers.beacon_otlp_http.include_metadata",
		"receivers.beacon_otlp_http.auth.authenticator",
		"processors.beacon_peer",
		"exporters.beaconjson.peer_user",
		"exporters.falcon_hec.peer_user",
	),
	"ExcerptPlan": setOf(
		"processors.claude_api_body.excerpt_plan",
		"exporters.beaconjson.excerpt_plan",
	),
	// CommandOutputPlan changes which file excerpt_plan names, and renders nothing of its own.
	"CommandOutputPlan": setOf(),
	"PrivacyStringLimit": setOf(
		"processors.beacon_privacy/splunk_hec.string_limit",
	),
	"ForwardContent": setOf(
		"processors.beacon_forward_filter.content",
	),
	"OTLPGRPCExporter": setOf(forwardExporterSettings("otlp_grpc")...),
	"OTLPHTTPExporter": setOf(forwardExporterSettings("otlp_http")...),
	"Deidentify": setOf(
		"exporters.beaconjson.deidentify_config",
		"exporters.falcon_hec.deidentify_config",
		"processors.beacon_privacy/deidentify.deidentify_config",
		"extensions.beacon_ingest.deidentify_config",
	),
}

func setOf(paths ...string) map[string]bool {
	set := make(map[string]bool, len(paths))
	for _, path := range paths {
		set[path] = true
	}
	return set
}

// renderedSettings are the settings text gives its components, as section.id.key[.key...]. The
// entries of a free-form map -- an exporter's headers -- are the operator's, not settings.
func renderedSettings(t *testing.T, text string) map[string]bool {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("collector config is not YAML: %v\n%s", err, text)
	}
	out := map[string]bool{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		m, ok := v.(map[string]any)
		if !ok || len(m) == 0 || strings.HasSuffix(path, ".headers") {
			out[path] = true
			return
		}
		for key, child := range m {
			walk(path+"."+key, child)
		}
	}
	for _, section := range []string{"receivers", "processors", "exporters", "extensions"} {
		for id, cfg := range doc[section].(map[string]any) {
			walk(section+"."+id, cfg)
		}
	}
	return out
}

// renderMatrix is every config the guard renders, built from the shape of endpointconfig.Config
// rather than from a list of the options the renderer reads today, so an option added later is
// exercised without anyone adding it here. Besides the zero config and testConfig, every exported
// field is filled, recursively: each pointer set, each slice and map given one element, each number
// non-zero, each string one of configStrings, and the bools all on, all off, or all on but one.
// Every string candidate is crossed with every bool assignment, so a branch that needs a string
// value and a bool together (LogAccess "restricted" with UserMode off) is taken too.
func renderMatrix(t *testing.T) map[string]endpointconfig.Config {
	t.Helper()
	matrix := map[string]endpointconfig.Config{"minimal": testConfig(t), "zero": {}}
	var bools []string
	var probe endpointconfig.Config
	configFill{on: func(string) bool { return true }, str: "x", bools: &bools}.set(reflect.ValueOf(&probe).Elem(), "cfg", 0)
	if len(bools) == 0 {
		t.Fatal("endpointconfig.Config has no bool field: the fill no longer reaches its fields")
	}
	assignments := map[string]func(string) bool{
		"all on":  func(string) bool { return true },
		"all off": func(string) bool { return false },
	}
	for _, off := range bools {
		assignments["all on but "+off] = func(path string) bool { return path != off }
	}
	for _, value := range configStrings(t) {
		for name, on := range assignments {
			var cfg endpointconfig.Config
			configFill{on: on, str: value}.set(reflect.ValueOf(&cfg).Elem(), "cfg", 0)
			matrix[fmt.Sprintf("%s, strings %q", name, value)] = cfg
		}
	}
	return matrix
}

// configFill fills a config value: bools from on (by field path), strings with str.
type configFill struct {
	on    func(path string) bool
	str   string
	bools *[]string // when set, collects the path of every bool filled
}

func (f configFill) set(v reflect.Value, path string, depth int) {
	if depth > 8 {
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		if f.bools != nil {
			*f.bools = append(*f.bools, path)
		}
		v.SetBool(f.on(path))
	case reflect.String:
		v.SetString(f.str)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		f.set(p.Elem(), path, depth+1)
		v.Set(p)
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Type().Field(i); field.IsExported() {
				f.set(v.Field(i), path+"."+field.Name, depth+1)
			}
		}
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		f.set(s.Index(0), path+"[]", depth+1)
		v.Set(s)
	case reflect.Map:
		key, elem := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		f.set(key, path+"{key}", depth+1)
		f.set(elem, path+"{}", depth+1)
		m := reflect.MakeMap(v.Type())
		m.SetMapIndex(key, elem)
		v.Set(m)
	}
}

// enumLike is a string literal a config value could be compared with: one short token, not a
// format string or a message.
var enumLike = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,40}$`)

// configStrings are the values the string fields are filled with: a placeholder, and every
// enumLike literal in the non-test sources of this package and the config package, where the
// values a renderer branches on are written (LogAccess "restricted", the OTLP forward protocols).
func configStrings(t *testing.T) []string {
	t.Helper()
	set := map[string]bool{"x": true}
	fset := token.NewFileSet()
	for _, dir := range []string{".", "../config"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no Go sources in %s (%v): the config package moved", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, err := strconv.Unquote(lit.Value); err == nil && enumLike.MatchString(s) {
						set[s] = true
					}
				}
				return true
			})
		}
	}
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

// A collector refuses a whole config that names a setting it does not have, and then records
// nothing at all. With no capabilities, the config names only settings every accepted collector
// has, whatever else cfg turns on; each capability adds only the settings it stands for, and does
// add them.
func TestEveryOptionalSettingIsRenderedOnlyForACollectorThatCanTakeIt(t *testing.T) {
	fields := reflect.VisibleFields(reflect.TypeOf(capabilities{}))
	type capabilityCase struct {
		name string
		caps capabilities
	}
	cases := []capabilityCase{{name: "none"}}
	var all capabilities
	for i, field := range fields {
		if _, ok := capabilitySettings[field.Name]; !ok {
			t.Fatalf("capabilitySettings has no entry for capabilities.%s: list the settings it renders", field.Name)
		}
		var only capabilities
		reflect.ValueOf(&only).Elem().Field(i).SetBool(true)
		reflect.ValueOf(&all).Elem().Field(i).SetBool(true)
		cases = append(cases, capabilityCase{field.Name, only})
	}
	cases = append(cases, capabilityCase{"all", all})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Each case renders a matrix of its own: rendering normalizes the destinations in place.
			t.Parallel()
			allowed := map[string]bool{}
			for path := range baselineSettings {
				allowed[path] = true
			}
			enabled := reflect.ValueOf(tc.caps)
			for i, field := range fields {
				if enabled.Field(i).Bool() {
					for path := range capabilitySettings[field.Name] {
						allowed[path] = true
					}
				}
			}
			seen := map[string]bool{}
			unexpected := map[string]string{} // setting -> a config that renders it
			for name, cfg := range renderMatrix(t) {
				for path := range renderedSettings(t, renderConfig(cfg, tc.caps)) {
					seen[path] = true
					if !allowed[path] && (unexpected[path] == "" || name < unexpected[path]) {
						unexpected[path] = name
					}
				}
			}
			for path, name := range unexpected {
				t.Errorf("renders %s (config %s), which a collector without that capability may refuse; "+
					"gate it on a field of capabilities", path, name)
			}
			if tc.name == "none" {
				// The matrix reaches every branch the baseline has, so the fill still takes the
				// branches an option guards.
				for path := range baselineSettings {
					if !seen[path] {
						t.Errorf("no config in the matrix renders %s", path)
					}
				}
			}
			for i, field := range fields {
				if !enabled.Field(i).Bool() {
					continue
				}
				for path := range capabilitySettings[field.Name] {
					if !seen[path] {
						t.Errorf("%s is never rendered with %s on", path, field.Name)
					}
				}
			}
		})
	}
}

// excerptPlanOf is the excerpt_plan text gives claude_api_body and beaconjson, "" where absent.
func excerptPlanOf(t *testing.T, text string) (processor, exporter string) {
	t.Helper()
	var doc struct {
		Processors struct {
			ClaudeAPIBody struct {
				ExcerptPlan string `yaml:"excerpt_plan"`
			} `yaml:"claude_api_body"`
		} `yaml:"processors"`
		Exporters struct {
			BeaconJSON struct {
				ExcerptPlan string `yaml:"excerpt_plan"`
			} `yaml:"beaconjson"`
		} `yaml:"exporters"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("collector config is not YAML: %v\n%s", err, text)
	}
	return doc.Processors.ClaudeAPIBody.ExcerptPlan, doc.Exporters.BeaconJSON.ExcerptPlan
}

// A collector from before excerpts has no excerpt_plan, and would refuse a config that set it: the
// config written for it leaves it out, and install accepts it. One that lists the marker is pointed
// at the plan `beacon rules` keeps in the endpoint's rules store: the plan of the fields it takes,
// unless it lists the marker of a plan that may hold command.output too, which it would otherwise
// refuse whole, with the excerpts of every rule.
func TestExcerptPlanIsRenderedOnlyForACollectorThatListsItsMarker(t *testing.T) {
	cfg := testConfig(t)
	cfg.Collector.BinaryPath = fakeCollector(t)
	written := func() string {
		t.Helper()
		if err := WriteConfig(cfg); err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(cfg.Collector.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}

	for name, stub := range map[string]struct {
		listing string
		err     error
	}{
		"older collector":            {baselineComponents, nil},
		"cannot list its components": {"", errors.New("unknown command")},
	} {
		stubComponents(t, stub.listing, stub.err)
		if text := written(); strings.Contains(text, "excerpt_plan") {
			t.Fatalf("%s: config sets excerpt_plan:\n%s", name, text)
		}
		if err := CheckComponents(cfg.Collector.BinaryPath, cfg); err != nil {
			t.Fatalf("%s: CheckComponents = %v, want it accepted", name, err)
		}
	}

	store := detect.StoreDir(cfg.UserMode)
	for _, tc := range []struct {
		name, listing, want string
	}{
		{"a collector from before command.output", withComponent(baselineComponents, "extensions", ExcerptPlanExtension), textscan.CompatPlanPath(store)},
		{"a collector that takes command.output",
			withComponent(withComponent(baselineComponents, "extensions", ExcerptPlanExtension), "extensions", CommandOutputPlanExtension), textscan.PlanPath(store)},
	} {
		stubComponents(t, tc.listing, nil)
		text := written()
		if processor, exporter := excerptPlanOf(t, text); processor != tc.want || exporter != tc.want {
			t.Fatalf("%s: excerpt_plan = %q (claude_api_body), %q (beaconjson), want the rules store's plan %q:\n%s", tc.name, processor, exporter, tc.want, text)
		}
		if err := CheckComponents(cfg.Collector.BinaryPath, cfg); err != nil {
			t.Fatalf("%s: CheckComponents = %v, want a marked collector accepted", tc.name, err)
		}
	}

	// A config whose collector cannot be found is written for the oldest collector it might be.
	cfg.Collector.BinaryPath = filepath.Join(t.TempDir(), "missing")
	if processor, exporter := excerptPlanOf(t, ConfigYAML(cfg)); processor != "" || exporter != "" {
		t.Fatal("excerpt_plan rendered for a collector that does not exist")
	}
}

func deidentifyConfigsOf(t *testing.T, text string) (beaconJSON, falconHEC, mainPrivacy, deidPrivacy string) {
	t.Helper()
	var doc struct {
		Processors struct {
			BeaconPrivacy struct {
				DeidentifyConfig string `yaml:"deidentify_config"`
			} `yaml:"beacon_privacy"`
			BeaconPrivacyDeid struct {
				DeidentifyConfig string `yaml:"deidentify_config"`
			} `yaml:"beacon_privacy/deidentify"`
		} `yaml:"processors"`
		Exporters struct {
			BeaconJSON struct {
				DeidentifyConfig string `yaml:"deidentify_config"`
			} `yaml:"beaconjson"`
			FalconHEC struct {
				DeidentifyConfig string `yaml:"deidentify_config"`
			} `yaml:"falcon_hec"`
		} `yaml:"exporters"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("collector config is not YAML: %v\n%s", err, text)
	}
	return doc.Exporters.BeaconJSON.DeidentifyConfig,
		doc.Exporters.FalconHEC.DeidentifyConfig,
		doc.Processors.BeaconPrivacy.DeidentifyConfig,
		doc.Processors.BeaconPrivacyDeid.DeidentifyConfig
}

func TestDeidentifyConfigIsRenderedOnlyForACollectorThatListsItsMarker(t *testing.T) {
	cfg := testConfig(t)
	cfg.Collector.BinaryPath = fakeCollector(t)
	cfg.Deidentify = &asymptoteobserve.DeidentifyConfig{Enabled: true}
	cfg.Destinations = &endpointconfig.Destinations{
		FalconHEC:   &endpointconfig.FalconHEC{Enabled: true, Endpoint: "https://falcon.example/hec", Token: "tok"},
		SplunkHEC:   &endpointconfig.SplunkHEC{Enabled: true, Endpoint: "https://splunk.example/hec", Token: "tok"},
		OTLPForward: &endpointconfig.OTLPForward{Enabled: true, Endpoint: "https://otlp.example:4317"},
	}

	// An older collector without beacon_deidentify gets no deidentify_config and is refused by CheckComponents.
	stubComponents(t, baselineComponents, nil)
	if bj, fh, mp, dp := deidentifyConfigsOf(t, ConfigYAML(cfg)); bj != "" || fh != "" || mp != "" || dp != "" {
		t.Fatalf("older collector: deidentify_config = (%q, %q, %q, %q), want all empty", bj, fh, mp, dp)
	}
	if err := CheckComponents(cfg.Collector.BinaryPath, cfg); err == nil {
		t.Fatal("older collector with deidentify enabled: CheckComponents = nil, want error")
	}

	// If listing components fails (timeout / unparseable), fail closed: CheckComponents refuses
	// and ConfigYAML still renders deidentify_config so an older collector refuses to start.
	stubComponents(t, "", errors.New("components timed out"))
	want := endpointconfig.ConfigPath(cfg.UserMode)
	if err := CheckComponents(cfg.Collector.BinaryPath, cfg); err == nil {
		t.Fatal("unreadable components with deidentify enabled: CheckComponents = nil, want error")
	}
	if bj, fh, mp, dp := deidentifyConfigsOf(t, ConfigYAML(cfg)); bj != want || fh != want || mp != "" || dp != want {
		t.Fatalf("unreadable components fail-closed: deidentify_config = (%q, %q, %q, %q), want (%q, %q, \"\", %q)", bj, fh, mp, dp, want, want, want)
	}

	// A collector listing beacon_deidentify receives deidentify_config on beaconjson, falcon_hec,
	// and beacon_privacy/deidentify (NEVER on main beacon_privacy, so beaconjson/falcon_hec always
	// de-identify under each event's resolved harness), and is accepted.
	fullListing := withComponent(baselineComponents, "extensions", DeidentifyExtension)
	fullListing = withComponent(fullListing, "extensions", PrivacyStringLimitExtension)
	fullListing = withComponent(fullListing, "processors", "beacon_privacy")
	fullListing = withComponent(fullListing, "processors", ForwardFilterProcessor)
	fullListing = withComponent(fullListing, "exporters", "falcon_hec")
	fullListing = withComponent(fullListing, "exporters", "splunk_hec")
	fullListing = withComponent(fullListing, "exporters", "otlp")
	stubComponents(t, fullListing, nil)
	rendered := ConfigYAML(cfg)
	if bj, fh, mp, dp := deidentifyConfigsOf(t, rendered); bj != want || fh != want || mp != "" || dp != want {
		t.Fatalf("marked collector: deidentify_config = (%q, %q, %q, %q), want (%q, %q, \"\", %q)", bj, fh, mp, dp, want, want, want)
	}
	if !strings.Contains(rendered, "beacon_privacy/deidentify, beacon_privacy/splunk_hec") {
		t.Fatalf("splunk_hec pipeline missing beacon_privacy/deidentify before beacon_privacy/splunk_hec:\n%s", rendered)
	}
	if err := CheckComponents(cfg.Collector.BinaryPath, cfg); err != nil {
		t.Fatalf("marked collector: CheckComponents = %v, want nil", err)
	}

	// Even before deidentify.enabled is toggled on in config.json, a marked collector still gets
	// deidentify_config so editing config.json takes effect live without repair.
	disabledCfg := cfg
	disabledCfg.Deidentify = nil
	if bj, fh, mp, dp := deidentifyConfigsOf(t, ConfigYAML(disabledCfg)); bj != want || fh != want || mp != "" || dp != want {
		t.Fatalf("marked collector with deidentify disabled: deidentify_config = (%q, %q, %q, %q), want live reload paths", bj, fh, mp, dp)
	}
}
