package antigravitysession

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// generationRow builds a gen_metadata row shaped like the ones agy writes: the metadata message in
// field 1, with token counts, sampling settings and labels around the fields Beacon reads.
func generationRow(lastStep int, model, display string) []byte {
	var labels [][]byte
	for _, kv := range [][2]string{{"trajectory_id", "66744af7-140f-4a89-a50a-dfc58d689db6"}, {"last_step_index", strconv.Itoa(lastStep)}, {"model_enum", "MODEL_PLACEHOLDER_M20"}} {
		var label []byte
		label = protowire.AppendTag(label, 1, protowire.BytesType)
		label = protowire.AppendString(label, kv[0])
		label = protowire.AppendTag(label, 2, protowire.BytesType)
		label = protowire.AppendString(label, kv[1])
		labels = append(labels, label)
	}
	var usage []byte
	usage = protowire.AppendTag(usage, 2, protowire.VarintType)
	usage = protowire.AppendVarint(usage, 15378)
	usage = protowire.AppendTag(usage, 3, protowire.VarintType)
	usage = protowire.AppendVarint(usage, 166)

	var metadata []byte
	metadata = protowire.AppendTag(metadata, 3, protowire.VarintType)
	metadata = protowire.AppendVarint(metadata, 1020)
	metadata = protowire.AppendTag(metadata, 4, protowire.BytesType)
	metadata = protowire.AppendBytes(metadata, usage)
	metadata = protowire.AppendTag(metadata, 15, protowire.Fixed64Type)
	metadata = protowire.AppendFixed64(metadata, 0x3ff0000000000000)
	if model != "" {
		metadata = protowire.AppendTag(metadata, 19, protowire.BytesType)
		metadata = protowire.AppendString(metadata, model)
	}
	for _, label := range labels {
		metadata = protowire.AppendTag(metadata, 20, protowire.BytesType)
		metadata = protowire.AppendBytes(metadata, label)
	}
	if display != "" {
		metadata = protowire.AppendTag(metadata, 21, protowire.BytesType)
		metadata = protowire.AppendString(metadata, display)
	}

	var row []byte
	row = protowire.AppendTag(row, 2, protowire.BytesType)
	row = protowire.AppendBytes(row, []byte{2, 3})
	row = protowire.AppendTag(row, 4, protowire.BytesType)
	row = protowire.AppendString(row, "ac96dd0f-dd57-4c0f-ba8f-3bfe293e1c83")
	row = protowire.AppendTag(row, 1, protowire.BytesType)
	row = protowire.AppendBytes(row, metadata)
	return row
}

// writeGenerations creates the conversation database Antigravity keeps beside the brain directory,
// <root>/conversations/<id>.db, with one gen_metadata row per given row.
func (f fixture) writeGenerations(t *testing.T, id string, rows ...[]byte) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(f.brainDir), "conversations", id+".db")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE `gen_metadata` (`idx` integer,`data` blob,`size` integer NOT NULL DEFAULT 0,PRIMARY KEY (`idx`))"); err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		if _, err := db.Exec("INSERT INTO gen_metadata (idx, data, size) VALUES (?, ?, ?)", i, row, len(row)); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// The transcripts never name the model; the conversation database's gen_metadata does, once per
// planner response, keyed by the last step the model was given. Every event of a planner response
// carries its model, and nothing else does.
func TestPlannerResponseEventsCarryTheModelFromTheConversationDatabase(t *testing.T) {
	f := newFixture(t)
	f.writeConversation(t, fixtureConversation, fullTranscriptName, fixtureSteps)
	// The fixture's planner responses are steps 1, 3 and 6.
	f.writeGenerations(t, fixtureConversation,
		generationRow(0, "gemini-3.6-flash", "Gemini 3.6 Flash (High)"),
		generationRow(2, "gemini-3.6-flash", "Gemini 3.6 Flash (High)"),
		generationRow(5, "gemini-3.8-flash", ""),
		[]byte{0x0a, 0xff}, // a row that does not decode is passed over
	)

	mapped := mapAll(t, f.brainDir)
	if got := actionsOf(mapped); len(got) != len(fixtureEvents) {
		t.Fatalf("actions = %v, want %v", got, fixtureEvents)
	}
	for _, item := range mapped {
		ev := item.Event
		switch ev.Event.Action {
		case "agent.reasoning", "agent.message", "tool.invoked", "token.usage":
			if ev.Model == "" {
				t.Fatalf("%s at line %d has no model", ev.Event.Action, item.SourceLine)
			}
		default:
			if ev.Model != "" {
				t.Fatalf("%s carries model %q, but no model produced it", ev.Event.Action, ev.Model)
			}
		}
	}

	usages := byAction(mapped, "token.usage")
	wantModels := []string{"gemini-3.6-flash", "gemini-3.6-flash", "gemini-3.8-flash"}
	for i, usage := range usages {
		if usage.Model != wantModels[i] || usage.GenAI.Request == nil || usage.GenAI.Request.Model != wantModels[i] {
			t.Fatalf("token.usage %d model = %q request = %+v, want %q", i, usage.Model, usage.GenAI.Request, wantModels[i])
		}
		if usage.GenAI.Usage.CostUSD != nil {
			t.Fatalf("token.usage %d carries cost %v: cost is never written from a price list", i, *usage.GenAI.Usage.CostUSD)
		}
	}
	detail, _ := usages[0].Raw["antigravity"].(map[string]interface{})
	if detail["model_display_name"] != "Gemini 3.6 Flash (High)" {
		t.Fatalf("token.usage raw = %v, want the display name", usages[0].Raw)
	}
	if usages[2].Raw != nil {
		t.Fatalf("token.usage without a display name has raw %v", usages[2].Raw)
	}
}

// The model only adds to what the transcript says: a conversation whose database is missing, has
// no gen_metadata table, or cannot be opened still maps every event, with the same ids.
func TestAConversationWithoutAReadableDatabaseMapsWithoutAModel(t *testing.T) {
	base := newFixture(t)
	base.writeConversation(t, fixtureConversation, fullTranscriptName, fixtureSteps)
	want := mapAll(t, base.brainDir)

	cases := map[string]func(f fixture){
		"no gen_metadata table": func(f fixture) {
			path := filepath.Join(filepath.Dir(f.brainDir), "conversations", fixtureConversation+".db")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("CREATE TABLE steps (idx integer)"); err != nil {
				t.Fatal(err)
			}
		},
		"not a database": func(f fixture) {
			path := filepath.Join(filepath.Dir(f.brainDir), "conversations", fixtureConversation+".db")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, "not sqlite")
		},
		"an opaque .pb conversation": func(f fixture) {
			path := filepath.Join(filepath.Dir(f.brainDir), "conversations", fixtureConversation+".pb")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, "\x8a\x02opaque")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.writeConversation(t, fixtureConversation, fullTranscriptName, fixtureSteps)
			setup(f)
			got := mapAll(t, f.brainDir)
			if len(got) != len(want) {
				t.Fatalf("mapped %d events, want %d", len(got), len(want))
			}
			for i := range got {
				if got[i].Event.Event.ID != want[i].Event.Event.ID || got[i].Event.Model != "" {
					t.Fatalf("event %d = %s model %q, want %s with no model", i, got[i].Event.Event.ID, got[i].Event.Model, want[i].Event.Event.ID)
				}
			}
		})
	}
}

func TestDecodeGenerationReadsTheModelAndTheStepItProduced(t *testing.T) {
	step, generation, ok := decodeGeneration(generationRow(4, "gemini-default", "Gemini 3.5 Flash (Medium)"))
	if !ok || step != 5 || generation.Model != "gemini-default" || generation.DisplayName != "Gemini 3.5 Flash (Medium)" {
		t.Fatalf("decodeGeneration = %d %+v %v", step, generation, ok)
	}
	// A row naming only the display name still identifies the model.
	if step, generation, ok := decodeGeneration(generationRow(0, "", "Gemini 3.5 Flash (Medium)")); !ok || step != 1 || generation.Model != "" {
		t.Fatalf("display-only row = %d %+v %v", step, generation, ok)
	}
	// A row naming neither, or with no step, or truncated, is not a generation Beacon can place.
	if _, _, ok := decodeGeneration(generationRow(3, "", "")); ok {
		t.Fatal("a row with no model was read")
	}
	row := generationRow(3, "gemini-3.6-flash", "")
	if _, _, ok := decodeGeneration(row[:len(row)-3]); ok {
		t.Fatal("a truncated row was read")
	}
	var noStep []byte
	noStep = protowire.AppendTag(noStep, 1, protowire.BytesType)
	inner := protowire.AppendTag(nil, 19, protowire.BytesType)
	inner = protowire.AppendString(inner, "gemini-3.6-flash")
	noStep = protowire.AppendBytes(noStep, inner)
	if _, _, ok := decodeGeneration(noStep); ok {
		t.Fatal("a row with no last_step_index was read")
	}
}
