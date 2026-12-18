package selfhost

import (
	_ "embed"
	"strconv"
	"time"
)

//go:embed settings.html
var settingsTemplates string

func (p page) Settings() bool {
	switch p.Page {
	case "devices", "mcp", "api-keys", "lenses":
		return p.Admin
	}
	return false
}

func eventCount(value int64) string {
	s := strconv.FormatInt(value, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Only presentation data goes into access lists. Full secrets are available
// separately, in the response to a successful creation request only.
type accessItem struct {
	ID, Name, Prefix, Access string
	Created, LastUsed        time.Time
	Expires                  *time.Time
	Expiring                 bool
}

type accessGroup struct {
	Title, Empty, Icon                string
	Path, Action, Button, Consequence string
	Items                             []accessItem
}

func (s *Server) appGroup() accessGroup {
	group := accessGroup{
		Title: "Connected apps", Empty: "No apps have signed in yet. Connect an agent to grant access in your browser.",
		Icon: "plug", Path: "/dashboard/mcp", Action: "disconnect", Button: "Disconnect",
		Consequence: "This app will lose access to Beacon. It will need to sign in again.",
	}
	for _, app := range s.connectedApps() {
		item := accessItem{ID: app.ID, Name: app.Name, Access: "Read only", Created: app.Created, LastUsed: app.LastUsed}
		if app.Write {
			item.Access = "Read + write"
		}
		group.Items = append(group.Items, item)
	}
	return group
}

func (s *Server) credentialGroup(kind string) accessGroup {
	group := accessGroup{Path: "/dashboard/api-keys", Action: "revoke", Button: "Revoke", Icon: "key"}
	switch kind {
	case kindCLI:
		group.Title, group.Empty, group.Icon = "CLI sign-ins", "No machines are signed in through the CLI.", "terminal"
		group.Button = "Sign out"
		group.Consequence = "This CLI session will end. The device can sign in again with beacon login."
	case kindAPI:
		group.Title, group.Empty = "API keys", "No active keys. Create a key to publish traces from a build or script."
		group.Consequence = "Any jobs using this key will lose access immediately. The key cannot be restored."
	case kindMCP:
		group.Title, group.Empty = "Access tokens", "No active tokens. Apps that sign in through the browser appear above."
		group.Path = "/dashboard/mcp"
		group.Consequence = "Agents using this token will lose access immediately. The token cannot be restored."
	}
	now := s.now()
	for _, c := range s.store.credentials(now, kind) {
		item := accessItem{ID: c.ID, Name: firstNonEmpty(c.Name, "Unnamed client"), Prefix: c.Prefix,
			Created: c.CreatedAt, LastUsed: c.LastUsedAt, Expires: c.ExpiresAt,
			Expiring: c.ExpiresAt != nil && c.ExpiresAt.Sub(now) <= 7*24*time.Hour}
		switch kind {
		case kindMCP:
			item.Access = "Read only"
			if c.has(scopeMCPWrite) {
				item.Access = "Read + write"
			}
		case kindAPI:
			item.Access = "Publish traces"
		case kindCLI:
			item.Prefix = ""
			item.Access = "Signed in"
		}
		group.Items = append(group.Items, item)
	}
	return group
}

// A file lens can supply an icon name. Use only known outlines, never markup
// supplied by its manifest.
func settingsIcon(name string) string {
	switch name {
	case "device":
		return "M3 4h18v12H3zM8 20h8M12 16v4"
	case "key":
		return "M14 13a5.5 5.5 0 1 0-3-3l-8 8v3h4v-3h3v-2zM16 7h.01"
	case "terminal":
		return "M4 5l7 7-7 7M13 19h7"
	case "list":
		return "M8 5h13M8 12h13M8 19h13M3 5h.01M3 12h.01M3 19h.01"
	case "check":
		return "M4 12l5 5L20 6"
	case "alert":
		return "M12 3L2 21h20zM12 10v4M12 17h.01"
	case "file":
		return "M6 2h8l5 5v15H6zM14 2v6h5M9 12h7M9 16h7"
	case "plug":
		return "M9 3v5M15 3v5M5 8h14M7 8v4a5 5 0 0 0 10 0V8M12 17v4"
	case "message":
		return "M3 4h18v13H9l-6 4zM7 9h10M7 13h6"
	case "shield":
		return "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5zM8.5 11l2.5 2.5 5-5"
	case "book":
		return "M12 6C9 4 6 4 2 5v14c4-1 7-1 10 1 3-2 6-2 10-1V5c-4-1-7-1-10 1v14"
	case "coins":
		return "M3 6a9 3 0 1 0 18 0 9 3 0 1 0-18 0v12a9 3 0 0 0 18 0V6M3 12a9 3 0 0 0 18 0"
	default:
		return "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"
	}
}
