// Package jsonmap reads the decoded JSON objects (map[string]interface{}) that session stores
// hand to the collector mappers. Every mapper used to carry its own copy of these readers, and
// the copies drifted: one trimmed, one stringified any value, one accepted numeric strings. Each
// reader here names its rule, so a mapper picks the rule its store needs instead of a private
// spelling of it.
package jsonmap

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Map is value as a JSON object, or nil.
func Map(value interface{}) map[string]interface{} {
	m, _ := value.(map[string]interface{})
	return m
}

// FirstMap is the first of keys whose value is a JSON object, or nil.
func FirstMap(m map[string]interface{}, keys ...string) map[string]interface{} {
	for _, key := range keys {
		if child, ok := m[key].(map[string]interface{}); ok {
			return child
		}
	}
	return nil
}

// FirstPresent is the value of the first of keys present in m, even a null; nil when none is.
func FirstPresent(m map[string]interface{}, keys ...string) interface{} {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value
		}
	}
	return nil
}

// String is value when it is a JSON string, else "".
func String(value interface{}) string {
	s, _ := value.(string)
	return s
}

// FirstString is the first non-empty JSON string among keys, as stored (untrimmed). A key whose
// value is not a string is skipped.
func FirstString(m map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if s, ok := m[key].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// Text renders a loosely typed content value as text: a string as is, an array as its items'
// text joined by newlines, an object as its "text", "content" or "value" field, and any other
// scalar through fmt.
func Text(value interface{}) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case []interface{}:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if text := Text(item); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]interface{}:
		return FirstText(v, "text", "content", "value")
	default:
		return fmt.Sprint(v)
	}
}

// FirstText is the first of keys whose Text is not blank, trimmed.
func FirstText(m map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			if text := strings.TrimSpace(Text(value)); text != "" {
				return text
			}
		}
	}
	return ""
}

// FirstTextRaw is FirstText without the trim, for bodies whose whitespace is content (a prompt,
// a raw arguments string).
func FirstTextRaw(m map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			if text := Text(value); text != "" {
				return text
			}
		}
	}
	return ""
}

// ExitCode reads a process's exit status: a JSON number, or a string holding one, that is a whole
// number a process can report. A process reports a 32-bit status, and the runtimes that record one
// reuse its keys for string statuses ("completed"), so a fraction, a word or a number past 32 bits
// is not an exit code and is absent rather than truncated or wrapped into a plausible-looking one --
// a 0 that reads as success for a call that failed. The check is also what lets a 32-bit build hold
// the result in an int.
func ExitCode(value interface{}) (int, bool) {
	var code int64
	switch v := value.(type) {
	case int:
		code = int64(v)
	case int64:
		code = v
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) || v < math.MinInt32 || v > math.MaxInt32 {
			return 0, false
		}
		code = int64(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		code = n
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, false
		}
		code = n
	default:
		return 0, false
	}
	if code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return int(code), true
}

// Int64 reads a JSON number, or a string holding an integer, as an int64. A JSON number arrives
// as float64, so a fraction, a non-finite value, or one that does not fit in an int64 is absent
// rather than truncated or wrapped into a different integer that still looks valid.
func Int64(value interface{}) (int64, bool) {
	switch v := value.(type) {
	case float64:
		// float64(math.MaxInt64) is 2^63, which is not an int64; MinInt64 is exactly -2^63.
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) || v < math.MinInt64 || v >= -float64(math.MinInt64) {
			return 0, false
		}
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// Count is Int64 for a value that counts something (tokens, bytes, lines): a negative count is
// not one.
func Count(value interface{}) (int64, bool) {
	n, ok := Int64(value)
	return n, ok && n >= 0
}

// DurationMS reads a duration in milliseconds. A count or an id has to be a whole number, but a
// duration can arrive as a fraction: a producer that timed with a fractional clock may send
// 812.4. Int64 rejects that, so a duration is read here instead, and a finite value that fits
// in an int64 is kept as whole milliseconds by flooring it. NaN, Inf, and a value that does not
// fit are still absent.
func DurationMS(value interface{}) (int64, bool) {
	switch v := value.(type) {
	case float64:
		return floorDuration(v)
	case int64:
		return v, true
	case int:
		return int64(v), true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, true
		}
		f, err := v.Float64()
		if err != nil {
			return 0, false
		}
		return floorDuration(f)
	case string:
		s := strings.TrimSpace(v)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, true
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		return floorDuration(f)
	default:
		return 0, false
	}
}

func floorDuration(v float64) (int64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	floored := math.Floor(v)
	// float64(math.MaxInt64) is 2^63, which is not an int64; MinInt64 is exactly -2^63.
	if floored < math.MinInt64 || floored >= -float64(math.MinInt64) {
		return 0, false
	}
	return int64(floored), true
}

// DecodeObject decodes text as a JSON object; nil when it is blank, null or not an object.
func DecodeObject(text string) map[string]interface{} {
	text = strings.TrimSpace(text)
	if text == "" || text == "null" {
		return nil
	}
	var out map[string]interface{}
	if json.Unmarshal([]byte(text), &out) != nil {
		return nil
	}
	return out
}

// MergeRaw merges fields into raw[namespace], the runtime's own block of event.raw, creating
// both as needed. Several contributors add fields to one event's block, and a shallow assignment
// would have each replace the ones before it. A fields map that is itself just
// {namespace: {...}} merges its inner fields, so the block never nests inside itself.
func MergeRaw(raw map[string]interface{}, namespace string, fields map[string]interface{}) map[string]interface{} {
	if inner, ok := fields[namespace].(map[string]interface{}); ok && len(fields) == 1 {
		fields = inner
	}
	if len(fields) == 0 {
		return raw
	}
	if raw == nil {
		raw = map[string]interface{}{}
	}
	block, _ := raw[namespace].(map[string]interface{})
	if block == nil {
		block = map[string]interface{}{}
	}
	for k, v := range fields {
		block[k] = v
	}
	raw[namespace] = block
	return raw
}

// WithGenAI applies edit to genAI, allocating it first when nil.
func WithGenAI(genAI *asymptoteobserve.GenAIInfo, edit func(*asymptoteobserve.GenAIInfo)) *asymptoteobserve.GenAIInfo {
	if genAI == nil {
		genAI = &asymptoteobserve.GenAIInfo{}
	}
	edit(genAI)
	return genAI
}

// MergeGenAI copies every block next sets onto base and returns base (or next, when base is
// nil). It copies all of them, so no mapper loses a block another mapper's copy would keep.
func MergeGenAI(base, next *asymptoteobserve.GenAIInfo) *asymptoteobserve.GenAIInfo {
	if base == nil {
		return next
	}
	if next == nil {
		return base
	}
	if next.Agent != nil {
		base.Agent = next.Agent
	}
	if next.Context != nil {
		base.Context = next.Context
	}
	if next.Conversation != nil {
		base.Conversation = next.Conversation
	}
	if next.DataSource != nil {
		base.DataSource = next.DataSource
	}
	if next.Embeddings != nil {
		base.Embeddings = next.Embeddings
	}
	if next.Evaluation != nil {
		base.Evaluation = next.Evaluation
	}
	if next.Input != nil {
		base.Input = next.Input
	}
	if next.Operation != nil {
		base.Operation = next.Operation
	}
	if next.Output != nil {
		base.Output = next.Output
	}
	if next.Prompt != nil {
		base.Prompt = next.Prompt
	}
	if next.Provider != nil {
		base.Provider = next.Provider
	}
	if next.Request != nil {
		base.Request = next.Request
	}
	if next.Response != nil {
		base.Response = next.Response
	}
	if next.Retrieval != nil {
		base.Retrieval = next.Retrieval
	}
	if next.SystemInstructions != nil {
		base.SystemInstructions = next.SystemInstructions
	}
	if next.Token != nil {
		base.Token = next.Token
	}
	if next.Tool != nil {
		base.Tool = next.Tool
	}
	if next.Usage != nil {
		base.Usage = next.Usage
	}
	if next.Workflow != nil {
		base.Workflow = next.Workflow
	}
	return base
}

// Language is the file.language Beacon records for path: its extension without the dot.
func Language(path string) string {
	return strings.TrimPrefix(filepath.Ext(path), ".")
}
