package handoff

import (
	"encoding/json"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/crushsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Crush keeps one SQLite store (.crush/crush.db) per project, indexed globally by projects.json.

type crushSource struct{ dir string }

func (s *crushSource) Harness() string { return HarnessCrush }

func (s *crushSource) store() *crushsession.Store {
	d := strings.TrimSpace(s.dir)
	if d == "" {
		return crushsession.NewStore("", "")
	}
	if strings.HasSuffix(strings.ToLower(d), ".json") {
		return crushsession.NewStore(d, "")
	}
	return crushsession.NewStore("", d)
}

func (s *crushSource) List() ([]Session, error) {
	listed, err := s.store().List()
	if err != nil && len(listed.Sessions) == 0 {
		return nil, err
	}
	sessions := make([]Session, 0, len(listed.Sessions))
	for _, ref := range listed.Sessions {
		title := oneLine(ref.Title)
		if title == "" {
			title = firstCrushPrompt(ref)
		}
		sessions = append(sessions, Session{
			Harness:    HarnessCrush,
			ID:         ref.ID,
			Title:      title,
			Directory:  ref.Database.ProjectPath,
			SourcePath: ref.Database.Path,
			UpdatedAt:  unixMS(ref.UpdatedAtMS()),
			Subagent:   ref.ParentSessionID != "",
			ParentID:   ref.ParentSessionID,
		})
	}
	return sessions, nil
}

func firstCrushPrompt(ref crushsession.SessionRef) string {
	data, err := crushsession.ReadSession(ref)
	if err != nil {
		return ""
	}
	for _, msg := range data.Messages {
		if msg.IsSummary || msg.Role != "user" {
			continue
		}
		var parts []crushsession.MessagePart
		if json.Unmarshal([]byte(msg.PartsJSON), &parts) != nil {
			continue
		}
		for _, p := range parts {
			if p.Type != "text" {
				continue
			}
			var d struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(p.Data, &d) == nil {
				if t := oneLine(d.Text); t != "" {
					return t
				}
			}
		}
	}
	return ""
}

func (s *crushSource) Events(session Session) ([]schema.Event, error) {
	listed, err := s.store().List()
	if err != nil && len(listed.Sessions) == 0 {
		return nil, err
	}
	for _, ref := range listed.Sessions {
		if ref.ID != session.ID {
			continue
		}
		if session.SourcePath != "" && ref.Database.Path != session.SourcePath {
			continue
		}
		data, err := crushsession.ReadSession(ref)
		if err != nil {
			return nil, err
		}
		mapped := crushsession.MapSession(data, crushsession.MapOptions{})
		return mappedEvents(mapped.Events, func(m *crushsession.MappedEvent) schema.Event { return m.Event }), nil
	}
	return nil, errSessionGone(session)
}
