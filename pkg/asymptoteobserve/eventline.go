package asymptoteobserve

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// eventLineMessageLimit is what an oversized event's message is cut to.
const eventLineMessageLimit = 1024

// FitEventLine returns the line a runtime-log writer appends for one event: within maxBytes, and with
// event.id stamped when the event has none. Every writer -- the hook adapter, the CLI and the
// collector exporter -- encodes its own event type and hands the result here, so what an oversized
// event loses, and in what order, is decided once.
//
// line is the writer's encoding of the event, carrying no event.id unless the event already has one.
// stamp re-encodes the writer's event with event.id set; it is nil when the event already has an id.
// A line that fits is kept as the writer encoded it, so stamp is only called for one. An oversized
// line is decoded and cut down, each step on top of the last, until it fits:
//
//  1. raw goes, the message is cut to 1 KiB, and field_truncated is set;
//  2. the content marker's excerpts go, and its excerpt_scan says the search is not complete;
//  3. an event carrying prompt text loses the other retained copies beside it, largest first and one
//     at a time (fitBesidePrompt), so a short prompt is not lost to the model input it came with;
//     when that cannot make it fit, the event goes on to the next step as it was;
//  4. retained content goes -- diffs, command output, prompt text, model input and output, tool
//     arguments and results -- and the content marker says it was held back;
//  5. only the blocks that identify and order the event remain.
//
// An event still over maxBytes is an error. The id is derived from the bytes about to be written, so
// a cut can never leave it describing an event that no longer exists, and an event already at the
// limit keeps its bytes and goes without one: the limit is a hard contract, and refusing an event
// over forty bytes of identity would be the worse trade.
func FitEventLine(line []byte, maxBytes int, stamp func(id string) ([]byte, error)) ([]byte, error) {
	if len(line) <= maxBytes {
		return stampEventLine(line, maxBytes, stamp)
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	// Numbers stay as written: a sequence or token count past 2^53 must not come back rounded.
	decoder.UseNumber()
	var event map[string]interface{}
	if err := decoder.Decode(&event); err != nil {
		return nil, fmt.Errorf("decode oversized event: %w", err)
	}
	for _, cut := range []func(map[string]interface{}, int) map[string]interface{}{
		anySize(dropRawAndMessage), anySize(dropExcerpts), fitBesidePrompt,
		anySize(compactRetainedContent), anySize(minimalEvent),
	} {
		event = cut(event, maxBytes)
		data, err := json.Marshal(event)
		if err != nil {
			return nil, err
		}
		if len(data) > maxBytes {
			continue
		}
		info, ok := event["event"].(map[string]interface{})
		if stamp == nil || !ok {
			return data, nil
		}
		return stampEventLine(data, maxBytes, func(id string) ([]byte, error) {
			info["id"] = id
			return json.Marshal(event)
		})
	}
	return nil, fmt.Errorf("event exceeds %d bytes after truncation", maxBytes)
}

// stampEventLine is line with event.id set to the id derived from line, as stamp encodes it, or line
// itself when there is nothing to stamp or the stamped line would not fit.
func stampEventLine(line []byte, maxBytes int, stamp func(id string) ([]byte, error)) ([]byte, error) {
	if stamp == nil {
		return line, nil
	}
	stamped, err := stamp(EventIDForLine(line))
	if err != nil {
		return nil, err
	}
	if len(stamped) > maxBytes {
		return line, nil
	}
	return stamped, nil
}

func dropRawAndMessage(event map[string]interface{}) map[string]interface{} {
	delete(event, "raw")
	if message, ok := event["message"].(string); ok {
		event["message"] = TruncateString(message, eventLineMessageLimit)
	}
	event["field_truncated"] = true
	return event
}

// dropExcerpts drops the excerpts a writer kept past its cut, before any of the text they extend,
// and records in the scan that what it found is gone. minimalEvent keeps the content marker
// whole, so this is also what keeps an excerpt from outliving the text it extends.
func dropExcerpts(event map[string]interface{}) map[string]interface{} {
	content, ok := event["content"].(map[string]interface{})
	if !ok {
		return event
	}
	if _, had := content["excerpts"]; had {
		delete(content, "excerpts")
		if scan, ok := content["excerpt_scan"].(map[string]interface{}); ok {
			scan["complete"] = false
		}
	}
	return event
}

// anySize is a cut that takes the same step whatever the limit.
func anySize(cut func(map[string]interface{}) map[string]interface{}) func(map[string]interface{}, int) map[string]interface{} {
	return func(event map[string]interface{}, _ int) map[string]interface{} { return cut(event) }
}

// besidePromptFields are the retained copies fitBesidePrompt may drop from an event that carries
// prompt text, each as its path from the top of the event.
var besidePromptFields = [][]string{
	{"gen_ai", "input"},
	{"gen_ai", "output"},
	{"gen_ai", "system_instructions"},
	{"gen_ai", "tool", "definitions"},
	{"gen_ai", "tool", "call", "arguments"},
	{"gen_ai", "tool", "call", "result"},
	{"command", "output"},
	{"file", "diff"},
}

// fitBesidePrompt drops, from an event that carries prompt text, the other retained copies it holds
// (the model input a runtime exported with the prompt, its output, tool definitions and results,
// command output, a diff), the largest first, until the event fits. The prompt is what the event is
// about and is usually short: dropping every retained text at once lost it to a model input many
// times its size, and with it the text the repeat filter pairs a prompt's reports by. It works on a
// copy and keeps it only when the event then fits: a prompt too big on its own is left to
// compactRetainedContent, which would otherwise find system instructions and tool definitions gone
// that it keeps. field_truncated, set by the first step, says something was cut, and the content
// marker is kept whole only when it describes the prompt, which stays whole; a marker of anything
// else (an answer the exporter retained beside the prompt, command output, a diff) says, as
// compactRetainedContent's does, that its text was held back. An event without prompt text is left
// to compactRetainedContent.
func fitBesidePrompt(event map[string]interface{}, maxBytes int) map[string]interface{} {
	prompt, _ := event["prompt"].(map[string]interface{})
	text, _ := prompt["text"].(string)
	if text == "" {
		return event
	}
	fitted := copyObjects(event)
	dropped := false
	for {
		data, err := json.Marshal(fitted)
		if err != nil {
			return event
		}
		if len(data) <= maxBytes {
			break
		}
		largest, size := -1, 0
		for i, path := range besidePromptFields {
			value, ok := lookupPath(fitted, path)
			if !ok {
				continue
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				return event
			}
			if len(encoded) > size {
				largest, size = i, len(encoded)
			}
		}
		if largest < 0 {
			return event
		}
		deletePath(fitted, besidePromptFields[largest])
		dropped = true
	}
	if content, ok := fitted["content"].(map[string]interface{}); ok && dropped && !describesText(content, text) {
		content["included"] = false
		content["truncated"] = true
	}
	return fitted
}

// describesText reports whether the content marker content is the marker of text stored whole: its
// hash is of the whole redacted text, which is what a writer stores when it does not cut it.
func describesText(content map[string]interface{}, text string) bool {
	hash, _ := content["hash"].(string)
	sum := sha256.Sum256([]byte(text))
	return hash != "" && hash == hex.EncodeToString(sum[:])
}

// copyObjects is value with every object in it copied, so keys can be deleted from the copy without
// touching value. Lists and other values are shared: nothing here changes them.
func copyObjects(value map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(value))
	for key, v := range value {
		if object, ok := v.(map[string]interface{}); ok {
			v = copyObjects(object)
		}
		out[key] = v
	}
	return out
}

func lookupPath(event map[string]interface{}, path []string) (interface{}, bool) {
	object := event
	for _, key := range path[:len(path)-1] {
		next, ok := object[key].(map[string]interface{})
		if !ok {
			return nil, false
		}
		object = next
	}
	value, ok := object[path[len(path)-1]]
	return value, ok && value != nil
}

// deletePath removes the value at path and every object on the way that it leaves empty, so an
// event does not carry "gen_ai":{} for a copy it dropped.
func deletePath(object map[string]interface{}, path []string) {
	if len(path) == 1 {
		delete(object, path[0])
		return
	}
	next, ok := object[path[0]].(map[string]interface{})
	if !ok {
		return
	}
	deletePath(next, path[1:])
	if len(next) == 0 {
		delete(object, path[0])
	}
}

// compactRetainedContent drops an event's retained text and records that it did, so a reader can
// still tell what the event was about and that its content was held back rather than never
// captured. The hash and byte count in the content marker describe the whole redacted text and stay.
func compactRetainedContent(event map[string]interface{}) map[string]interface{} {
	if file, ok := event["file"].(map[string]interface{}); ok {
		delete(file, "diff")
	}
	if command, ok := event["command"].(map[string]interface{}); ok {
		delete(command, "output")
	}
	if prompt, ok := event["prompt"].(map[string]interface{}); ok {
		delete(prompt, "text")
	}
	if genAI, ok := event["gen_ai"].(map[string]interface{}); ok {
		delete(genAI, "input")
		delete(genAI, "output")
		if tool, ok := genAI["tool"].(map[string]interface{}); ok {
			if call, ok := tool["call"].(map[string]interface{}); ok {
				delete(call, "arguments")
				delete(call, "result")
			}
		}
		// An event whose only gen_ai content was the turn text drops the object rather than
		// writing "gen_ai":{}.
		if len(genAI) == 0 {
			delete(event, "gen_ai")
		}
	}
	if content, ok := event["content"].(map[string]interface{}); ok {
		content["included"] = false
		content["truncated"] = true
		delete(content, "excerpts")
	}
	return event
}

// minimalEventKeys are the top-level blocks an event keeps when nothing else fits: what it was,
// when, in what order, from whom and which session, and its provenance markers.
var minimalEventKeys = []string{
	"timestamp", "sequence", "vendor", "product", "schema_version", "event", "action", "severity",
	"endpoint", "user", "harness", "origin", "run", "session", "trace",
	"error", "tool", "file", "command", "mcp", "approval", "policy",
	"content", "destination", "health", "model", "repository",
	"branch", "message",
}

func minimalEvent(event map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{"field_truncated": true}
	for _, key := range minimalEventKeys {
		if value, ok := event[key]; ok && value != nil {
			out[key] = value
		}
	}
	if genAI, ok := event["gen_ai"].(map[string]interface{}); ok {
		summary := map[string]interface{}{}
		for _, key := range []string{"operation", "usage", "response", "provider"} {
			if value := genAI[key]; value != nil {
				summary[key] = value
			}
		}
		if tool, ok := genAI["tool"].(map[string]interface{}); ok {
			toolSummary := map[string]interface{}{"name": tool["name"], "type": tool["type"]}
			if call, ok := tool["call"].(map[string]interface{}); ok {
				toolSummary["call"] = map[string]interface{}{"id": call["id"]}
			}
			summary["tool"] = toolSummary
		}
		if len(summary) > 0 {
			out["gen_ai"] = summary
		}
	}
	return out
}
