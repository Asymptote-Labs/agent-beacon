package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
)

// Hosted use: the self-hosted Beacon server (internal/selfhost) serves this package's JSON-RPC
// surface over Streamable HTTP, under its own name and with tools of its own. Nothing here changes
// what the local stdio server offers.

// ToolHandler answers one tool call. Its result is encoded as JSON into the tool result's text.
type ToolHandler func(ctx context.Context, args map[string]interface{}) (interface{}, error)

// AddTool registers a tool, replacing one already registered under the same name in place.
func (s *Server) AddTool(name, description string, schema map[string]interface{}, handler ToolHandler) {
	if _, ok := s.tools[name]; !ok {
		s.order = append(s.order, name)
	}
	s.tools[name] = Tool{Name: name, Description: description, InputSchema: schema, handler: handler}
}

// RemoveTool drops a registered tool.
func (s *Server) RemoveTool(name string) {
	if _, ok := s.tools[name]; !ok {
		return
	}
	delete(s.tools, name)
	for i, existing := range s.order {
		if existing == name {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

// SetIdentity names the server in its initialize answer, lists the protocol versions it accepts
// from a client (the first is offered when the client asks for another), and sets the instructions
// it hands the client.
func (s *Server) SetIdentity(name string, protocolVersions []string, instructions string) {
	s.name = name
	s.protocolVersions = append([]string(nil), protocolVersions...)
	s.instructions = instructions
}

// HandleMessage answers one JSON-RPC message. ok is false for a notification, which gets no
// response.
func (s *Server) HandleMessage(ctx context.Context, data []byte) (response []byte, ok bool) {
	answer, ok := s.handle(ctx, data)
	if !ok {
		return nil, false
	}
	encoded, err := json.Marshal(answer)
	if err != nil {
		encoded, _ = json.Marshal(errorResponse(nullID, -32603, "internal error"))
	}
	return encoded, true
}

// ObjectSchema is the JSON schema of a tool's arguments.
func ObjectSchema(properties map[string]interface{}, required []string, description string) map[string]interface{} {
	return objectSchema(properties, required, description)
}

func (s *Server) initializeResult(params json.RawMessage) map[string]interface{} {
	name := s.name
	if name == "" {
		name = "beacon"
	}
	protocol := "2024-11-05"
	if len(s.protocolVersions) > 0 {
		protocol = s.protocolVersions[0]
		var asked struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(params, &asked)
		for _, version := range s.protocolVersions {
			if version == asked.ProtocolVersion {
				protocol = version
			}
		}
	}
	result := map[string]interface{}{
		"protocolVersion": protocol,
		"capabilities": map[string]interface{}{
			"tools":   map[string]interface{}{},
			"prompts": map[string]interface{}{},
		},
		"serverInfo": map[string]string{
			"name":    name,
			"version": version.GetVersion(),
		},
	}
	if s.instructions != "" {
		result["instructions"] = s.instructions
	}
	return result
}

// AliasTool registers an existing tool under a second name, with the same schema and handler.
func (s *Server) AliasTool(existing, alias string) bool {
	tool, ok := s.tools[existing]
	if !ok {
		return false
	}
	if _, taken := s.tools[alias]; !taken {
		s.order = append(s.order, alias)
	}
	tool.Name = alias
	s.tools[alias] = tool
	return true
}
