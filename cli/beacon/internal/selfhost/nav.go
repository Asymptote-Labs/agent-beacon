package selfhost

import (
	"html"
	"regexp"
	"strings"
)

// The sidebar is the same on every page: Beacon Cloud's groups (Observe, Identity), with the local
// dashboard's analytics pages between them. The dashboard's own pages get it in place of theirs,
// so moving between a dashboard page and one of the server's does not change the navigation.

type navLink struct {
	key, href, label string
}

type navGroup struct {
	title string
	links []navLink
}

var navigation = []navGroup{
	{"Observe", []navLink{
		{"sessions", "/", "Agent Activity"},
		{"findings", "/dashboard/findings", "Findings"},
		{"shared", "/dashboard/shared", "Shared Traces"},
		{"memory", "/dashboard/memory", "Memory"},
		{"lenses", "/dashboard/lenses", "Lenses"},
	}},
	{"Analytics", []navLink{
		{"tokens", "/tokens.html", "Token Usage"},
		{"overview", "/overview.html", "Activity Overview"},
		{"inventory", "/inventory.html", "Agent Inventory"},
		{"detections", "/detections.html", "Detections"},
	}},
	{"Identity", []navLink{
		{"devices", "/dashboard/devices", "Devices"},
		{"mcp", "/dashboard/mcp", "MCP Access"},
		{"api-keys", "/dashboard/api-keys", "API Keys"},
	}},
}

// dashboardPages says which entry a page of the local dashboard belongs under.
var dashboardPages = map[string]string{
	"/": "sessions", "/index.html": "sessions", "/session.html": "sessions",
	"/findings.html": "findings", "/memory.html": "memory",
	"/tokens.html": "tokens", "/overview.html": "overview",
	"/inventory.html": "inventory", "/inventory-hooks.html": "inventory", "/detections.html": "detections",
}

// navIcons are the dashboard's own icons where it has one for the entry (static/app.js draws
// them in the browser; these pages run no script), and plain shapes for the server's entries.
var navIcons = map[string]string{
	"sessions":   `<svg viewBox="0 0 24 24"><path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/></svg>`,
	"findings":   `<svg viewBox="0 0 24 24"><path d="M21.73 18 13.73 4a2 2 0 0 0-3.46 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`,
	"memory":     `<svg viewBox="0 0 24 24"><path d="M15.5 2H8.6c-.4 0-.8.2-.9.5L4.4 9.1a1 1 0 0 0 .9 1.5h13.4a1 1 0 0 0 .9-1.5L16.4 2.5c-.2-.3-.5-.5-.9-.5Z"/><path d="m12 10.6 0 11.4"/><path d="M8 14h8"/><path d="M9 18h6"/></svg>`,
	"tokens":     `<svg viewBox="0 0 24 24"><circle cx="8" cy="8" r="6"/><path d="M18.09 10.37A6 6 0 1 1 10.34 18"/><path d="M7 6h1v4"/><path d="m16.71 13.88.7.71-2.82 2.82"/></svg>`,
	"overview":   `<svg viewBox="0 0 24 24"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>`,
	"inventory":  `<svg viewBox="0 0 24 24"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg>`,
	"detections": `<svg viewBox="0 0 24 24"><path d="M19.07 4.93A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/></svg>`,
	"shared":     `<svg viewBox="0 0 24 24"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.6 13.5 6.8 4"/><path d="m15.4 6.5-6.8 4"/></svg>`,
	"lenses":     `<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>`,
	"devices":    `<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/><path d="M12 16v4"/></svg>`,
	"mcp":        `<svg viewBox="0 0 24 24"><path d="M9 2v6"/><path d="M15 2v6"/><path d="M6 8h12v4a6 6 0 0 1-12 0Z"/><path d="M12 18v4"/></svg>`,
	"api-keys":   `<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9"/><path d="m17 6 3 3"/><path d="m14 9 2 2"/></svg>`,
	"signout":    `<svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>`,
}

func navItem(icon, label string) string {
	return `<span class="nav-icon" aria-hidden="true">` + navIcons[icon] + `</span><span>` + html.EscapeString(label) + `</span>`
}

// navHTML is the sidebar with the entry named by active marked as the current page.
func navHTML(active, csrf string) string {
	var b strings.Builder
	b.WriteString(`<nav class="nav-toggle" aria-label="Dashboard navigation">`)
	for _, group := range navigation {
		b.WriteString(`<div class="nav-section"><div class="nav-section-title">` + group.title + `</div>`)
		for _, link := range group.links {
			attrs := ""
			if link.key == active {
				attrs = ` class="active" aria-current="page"`
			}
			b.WriteString(`<a` + attrs + ` href="` + link.href + `">` + navItem(link.key, link.label) + `</a>`)
		}
		b.WriteString(`</div>`)
	}
	b.WriteString(`<div class="nav-section"><div class="nav-section-title">Account</div>` +
		`<form class="srv-nav-form" method="post" action="/logout"><input type="hidden" name="csrf" value="` + html.EscapeString(csrf) + `">` +
		`<button class="srv-signout" type="submit">` + navItem("signout", "Sign out") + `</button></form></div>`)
	b.WriteString(`</nav>`)
	return b.String()
}

var (
	dashboardNavBlock = regexp.MustCompile(`(?s)<nav class="nav-toggle".*?</nav>`)
	dashboardHeadEnd  = []byte("</head>")
)

// withServerNav gives a page of the local dashboard the server's sidebar and stylesheet.
func withServerNav(page []byte, path, csrf string) []byte {
	nav := navHTML(dashboardPages[path], csrf)
	replaced := false
	page = dashboardNavBlock.ReplaceAllFunc(page, func(found []byte) []byte {
		if replaced {
			return found
		}
		replaced = true
		return []byte(nav)
	})
	link := []byte(`<link rel="stylesheet" href="/_server/server.css">` + "\n  </head>")
	if i := strings.Index(string(page), string(dashboardHeadEnd)); i >= 0 {
		page = append(page[:i:i], append(link, page[i+len(dashboardHeadEnd):]...)...)
	}
	return page
}
