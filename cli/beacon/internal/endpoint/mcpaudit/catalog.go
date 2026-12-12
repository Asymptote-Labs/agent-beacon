package mcpaudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const maxToolCatalogBytes = 1 << 20

// ToolCatalog is a local, operator-supplied list of tool names per agent/server.
// Its zero value has no entries. It is not evidence of tool use or log coverage.
type ToolCatalog struct {
	tools map[serverKey][]string
}

type toolCatalogFile struct {
	Version int                 `json:"version"`
	Servers []toolCatalogServer `json:"servers"`
}

type toolCatalogServer struct {
	Agent  string   `json:"agent"`
	Server string   `json:"server"`
	Tools  []string `json:"tools"`
}

// ReadToolCatalog accepts a bounded, versioned manifest. It takes a reader so
// catalog validation does not choose paths, start servers, or perform I/O itself.
func ReadToolCatalog(r io.Reader) (ToolCatalog, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxToolCatalogBytes+1))
	if err != nil {
		return ToolCatalog{}, fmt.Errorf("read tool catalog: %w", err)
	}
	if len(data) > maxToolCatalogBytes {
		return ToolCatalog{}, errors.New("tool catalog exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var file toolCatalogFile
	if err := decoder.Decode(&file); err != nil {
		return ToolCatalog{}, fmt.Errorf("decode tool catalog: %w", err)
	}
	if !errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) {
		return ToolCatalog{}, errors.New("tool catalog must contain exactly one JSON document")
	}
	if file.Version != 1 || file.Servers == nil {
		return ToolCatalog{}, errors.New("tool catalog requires version 1 and a servers array")
	}
	catalog := ToolCatalog{tools: make(map[serverKey][]string, len(file.Servers))}
	for i, entry := range file.Servers {
		if !validCatalogLabel(entry.Agent) || !validCatalogLabel(entry.Server) || entry.Tools == nil {
			return ToolCatalog{}, fmt.Errorf("tool catalog servers[%d] requires valid agent and server names and a tools array", i)
		}
		key := serverKey{configAgent(agentName(entry.Agent)), normalize(entry.Server)}
		if _, exists := catalog.tools[key]; exists {
			return ToolCatalog{}, fmt.Errorf("duplicate agent/server at tool catalog servers[%d]", i)
		}
		tools := make([]string, 0, len(entry.Tools))
		seen := make(map[string]struct{}, len(entry.Tools))
		for j, name := range entry.Tools {
			if !validCatalogLabel(name) {
				return ToolCatalog{}, fmt.Errorf("invalid name at tool catalog servers[%d].tools[%d]", i, j)
			}
			name = normalize(name)
			if _, exists := seen[name]; exists {
				return ToolCatalog{}, fmt.Errorf("duplicate name at tool catalog servers[%d].tools[%d]", i, j)
			}
			seen[name] = struct{}{}
			tools = append(tools, name)
		}
		catalog.tools[key] = tools
	}
	return catalog, nil
}

func validCatalogLabel(label string) bool {
	return len(label) <= 512 && strings.TrimSpace(label) != "" && !strings.ContainsFunc(label, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}
