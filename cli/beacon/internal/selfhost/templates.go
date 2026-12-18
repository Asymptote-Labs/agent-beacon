package selfhost

// serverCSS adds to the dashboard's stylesheet only what the server's own pages need. It uses the
// dashboard's variables, so the pages follow its colors.
const serverCSS = `
.srv-narrow { width: 100%; max-width: 34rem; margin: 1.5rem auto; justify-self: center; }
.srv-stack > * + * { margin-top: 1rem; }
.srv-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(19rem, 1fr)); gap: 1rem; }
.srv-card { border: 1px solid var(--line); border-radius: 12px; padding: 1rem 1.1rem; background: var(--panel); }
.srv-card h3 { margin: 0 0 0.35rem; font-size: 1.05rem; overflow-wrap: anywhere; }
.srv-card dl { display: grid; grid-template-columns: auto 1fr; gap: 0.2rem 0.75rem; margin: 0.6rem 0; font-size: 0.9rem; }
.srv-card dt { color: var(--muted); }
.srv-card dd { margin: 0; overflow-wrap: anywhere; }
.srv-badge { display: inline-block; border: 1px solid var(--line); border-radius: 999px; padding: 0.05rem 0.55rem; font-size: 0.78rem; background: var(--panel-soft); }
.srv-badge.revoked { color: var(--danger); border-color: var(--danger); }
.srv-badge.medium { color: var(--warn); border-color: var(--warn); }
.srv-badge.ok, .srv-badge.resolved { color: var(--ok); border-color: var(--ok); }
.srv-inline { display: inline-flex; gap: 0.4rem; align-items: center; flex-wrap: wrap; margin: 0; }
.srv-inline input[type=text], .srv-inline input[type=number] { min-width: 0; }
.srv-generate { flex-shrink: 0; }
.srv-memory-intro p { margin-top: 0.35rem; }
@media (max-width: 760px) { .srv-memory-intro { flex-direction: column; } }
.srv-lesson { display: grid; gap: 0.6rem; margin-top: 0.65rem; }
.srv-lesson textarea { box-sizing: border-box; width: 100%; min-height: 5.5rem; resize: vertical; field-sizing: content; padding: 0.7rem; font: inherit; color: var(--text); background: var(--panel-soft); border: 1px solid var(--line); border-radius: 8px; }
.srv-evidence { margin-top: 0.5rem; font-size: 0.88rem; overflow-wrap: anywhere; }
.srv-evidence summary { cursor: pointer; }
.srv-evidence li { margin: 0.35rem 0; }
.srv-form { display: flex; gap: 0.6rem; align-items: end; flex-wrap: wrap; }
.srv-form label { display: grid; gap: 0.25rem; font-size: 0.85rem; color: var(--muted); }
.srv-danger { color: var(--danger); border-color: var(--danger); background: transparent; }
.srv-primary { background: var(--text); color: var(--bg); border-color: var(--text); }
.srv-code { display: block; white-space: pre-wrap; overflow-wrap: anywhere; background: var(--panel-soft); border: 1px solid var(--line); border-radius: 8px; padding: 0.7rem 0.8rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; margin: 0.5rem 0; }
.srv-flash { border: 1px solid var(--ok); color: var(--ok); border-radius: 8px; padding: 0.6rem 0.8rem; margin-bottom: 1rem; }
.srv-flash.error { border-color: var(--danger); color: var(--danger); }
.srv-once { border: 1px solid var(--warn); border-radius: 8px; padding: 0.8rem; margin-bottom: 1rem; }
.srv-list { list-style: none; padding: 0; margin: 0; }
.srv-list > li { border-top: 1px solid var(--line); padding: 0.8rem 0; }
.srv-list > li:first-child { border-top: 0; }
.srv-row { display: flex; gap: 0.6rem; align-items: baseline; flex-wrap: wrap; }
.srv-row h3 { margin: 0; font-size: 1rem; }
.srv-msg { border: 1px solid var(--line); border-radius: 12px; padding: 0.8rem 1rem; margin: 0.8rem 0; }
.srv-msg.user { background: var(--panel-soft); }
.srv-msg header { display: flex; gap: 0.6rem; font-size: 0.8rem; color: var(--muted); margin-bottom: 0.4rem; text-transform: capitalize; }
.srv-msg .srv-text { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font: inherit; }
.srv-msg details { margin-top: 0.5rem; }
.srv-msg summary { cursor: pointer; color: var(--muted); font-size: 0.85rem; }
.srv-nav-form { margin: 0; }
.nav-toggle .srv-signout { position: relative; width: 100%; display: flex; align-items: center; gap: 0.6rem; min-height: 1.95rem; padding: 0.42rem 0.58rem; border: 0; border-radius: 9px; background: none; color: #374151; font: inherit; font-size: 0.8rem; font-weight: 600; text-align: left; cursor: pointer; box-shadow: none; }
.nav-toggle .srv-signout:hover { background: var(--panel-soft); color: var(--text); }
body.nav-collapsed .nav-toggle .srv-signout { justify-content: center; padding: 0.5rem; }
body.nav-collapsed .nav-toggle .srv-signout span:not(.nav-icon) { display: none; }
body.srv-bare { padding-left: 0; }
body.srv-bare .topbar { display: none; }
body.srv-bare main { max-width: 60rem; margin: 0 auto; }
.srv-brand { display: flex; align-items: center; justify-content: center; gap: 0.6rem; margin: 2.5rem 0 0; font-size: 1.15rem; font-weight: 750; letter-spacing: -0.03em; }
.srv-brand .muted { font-weight: 500; letter-spacing: 0; }
.srv-empty { color: var(--muted); padding: 1rem 0; }
`

// pageTemplates are the server's own pages. The shell (topbar, navigation, panels, tables) is the
// local dashboard's markup, so its stylesheet lays them out; the navigation groups and the page
// names follow Beacon Cloud's dashboard.
const pageTemplates = `
{{define "top"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Beacon | {{.Title}}</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="stylesheet" href="/styles.css">
<link rel="stylesheet" href="/_server/server.css">
<link rel="stylesheet" href="/dashboard.css">
{{if .ScriptNonce}}<script nonce="{{.ScriptNonce}}" src="/theme.js"></script>{{end}}
</head>
<body data-page="server"{{if not .Admin}} class="srv-bare"{{end}}>
<header class="topbar">
<div><p class="eyebrow">Self-hosted</p><h1>{{.Title}}</h1></div>
{{if .Admin}}{{navbar .Page .CSRF}}{{end}}
</header>
<main>
{{if not .Admin}}<p class="srv-brand"><img src="/logo.svg" alt="" width="30" height="30"> Beacon <span class="muted">self-hosted</span></p>{{end}}
{{if .Notice}}<p class="srv-flash" role="status">{{.Notice}}</p>{{end}}
{{if .Error}}<p class="srv-flash error" role="alert">{{.Error}}</p>{{end}}
{{end}}

{{define "bottom"}}</main>
</body>
</html>{{end}}

{{define "status"}}{{template "top" .}}
<section class="panel srv-narrow"><h2>{{.Title}}</h2><p class="muted">{{.Data}}</p></section>
{{template "bottom" .}}{{end}}

{{define "login"}}{{template "top" .}}
<section class="panel srv-narrow srv-stack">
<h2>Sign in to this Beacon server</h2>
<p class="muted">Enter the admin secret. It was printed once, when the server first started; <code>beacon server reset-admin-secret</code> on the server makes a new one.</p>
<form method="post" action="/login" class="srv-stack">
<input type="hidden" name="next" value="{{.Data.Next}}">
<label>Admin secret <input type="password" name="secret" autocomplete="current-password" autofocus required></label>
<button class="srv-primary" type="submit">Sign in</button>
</form>
</section>
{{template "bottom" .}}{{end}}

{{define "approve"}}{{template "top" .}}
<section class="panel srv-narrow srv-stack">
{{if .Data.Enroll}}
<h2>Connect this device?</h2>
<p class="muted">A machine is asking to forward its agent sessions to this server. Approve only if you just ran <code>beacon endpoint connect</code> on it.</p>
<div class="srv-card"><h3>{{if .Data.Device.Hostname}}{{.Data.Device.Hostname}}{{else}}Unnamed machine{{end}}</h3>
<dl>
<dt>Install ID</dt><dd>{{.Data.Device.InstallID}}</dd>
<dt>System</dt><dd>{{.Data.Device.OS}} {{.Data.Device.Arch}}</dd>
<dt>Beacon</dt><dd>{{.Data.Device.BeaconVersion}}</dd>
<dt>Install</dt><dd>{{.Data.Device.InstallMode}}</dd>
<dt>Privacy mode</dt><dd>{{if .Data.Device.PrivacyMode}}{{.Data.Device.PrivacyMode}}{{else}}standard{{end}}</dd>
</dl></div>
{{else}}
<h2>Sign in to the Beacon CLI?</h2>
<p class="muted">{{if .Data.Client}}<strong>{{.Data.Client}}</strong>{{else}}The Beacon CLI{{end}} is asking to sign in as {{.Data.Email}}. Approve only if you just ran <code>beacon login</code>. Signing in alone sends no telemetry.</p>
{{if .Data.Scopes}}<p>It will be able to:</p><ul>{{range .Data.Scopes}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{end}}
<form method="post" action="{{.Data.Action}}" class="srv-inline">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="state" value="{{.Data.State}}">
<input type="hidden" name="port" value="{{.Data.Port}}">
<button class="srv-primary" type="submit" name="action" value="approve">{{if .Data.Enroll}}Connect device{{else}}Approve{{end}}</button>
<button type="submit" name="action" value="deny">Cancel</button>
</form>
</section>
{{template "bottom" .}}{{end}}

{{define "oauth"}}{{template "top" .}}
<section class="panel srv-narrow srv-stack">
<h2>Connect {{.Data.Client}} to Beacon MCP?</h2>
<p class="muted">After you approve, you are sent back to <code>{{.Data.Redirect}}</code>.</p>
<form method="post" action="/oauth/authorize" class="srv-stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{range $key, $value := .Data.Keep}}<input type="hidden" name="{{$key}}" value="{{$value}}">{{end}}
<p><strong>Read</strong> is always granted: the agent can search and read your sessions (prompts, responses, tool calls and output, commands and file edits), your findings and your memory.</p>
{{if .Data.OfferWrite}}<label class="srv-inline"><input type="checkbox" name="write"> <span><strong>Write</strong>: also share sessions, record feedback on findings, and file and review memory candidates.</span></label>{{end}}
<p class="muted">Neither lets the agent change your sessions, your devices, or anything on your machine.</p>
<div class="srv-inline">
<button class="srv-primary" type="submit" name="action" value="approve">Approve</button>
<button type="submit" name="action" value="deny">Cancel</button>
</div>
</form>
</section>
{{template "bottom" .}}{{end}}

{{define "devices"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>Devices</h2>
<p class="muted">A device is one machine running Beacon that forwards its sessions to this server. Each device has its own key, so you can revoke one without touching the others.</p>
</div></section>
<section class="panel">
<h2>Connect a device</h2>
<p class="muted">On the machine, sign in to this server and connect. Signing in alone sends no telemetry.</p>
<code class="srv-code">beacon login --auth-url {{.URL}}
beacon endpoint connect</code>
<p class="muted">Each time a device connects it also uploads the sessions it found on disk from the last 30 days. Pass <code>--no-backfill</code> to skip that. A system-wide install connects with <code>sudo beacon endpoint connect --system --dashboard-url {{.URL}}</code>.</p>
</section>
<section class="panel">
<h2>Your devices</h2>
{{if .Data}}<div class="srv-grid">
{{range .Data}}<div class="srv-card">
<h3>{{if .Hostname}}{{.Hostname}}{{else}}Unnamed machine{{end}} {{if .RevokedAt}}<span class="srv-badge revoked">Revoked</span>{{end}}</h3>
<dl>
<dt>Install ID</dt><dd>{{.InstallID}}</dd>
<dt>Key</dt><dd>{{if .KeyPrefix}}{{.KeyPrefix}}…{{else}}Waiting for re-enrollment{{end}}</dd>
<dt>Created</dt><dd>{{date .CreatedAt}}</dd>
<dt>Last heard</dt><dd>{{if .LastSeenAt.IsZero}}Waiting for first event{{else}}{{ago .LastSeenAt}}{{end}}</dd>
<dt>Events</dt><dd>{{.RuntimeEvents}}</dd>
<dt>System</dt><dd>{{.OS}} {{.Arch}} · Beacon {{.BeaconVersion}}</dd>
<dt>Privacy mode</dt><dd>{{if .PrivacyMode}}{{.PrivacyMode}}{{else}}standard{{end}}</dd>
</dl>
<form method="post" action="/dashboard/devices" class="srv-inline">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="device" value="{{.ID}}">
{{if .RevokedAt}}<button type="submit" name="action" value="allow">Allow re-enrollment</button>
{{else}}<button class="srv-danger" type="submit">Revoke device</button>{{end}}
</form>
</div>{{end}}
</div>{{else}}<p class="srv-empty">No device is connected yet.</p>{{end}}
<p class="muted">A revoked key cannot be restored. To reconnect a trusted machine, allow re-enrollment here and run <code>beacon endpoint connect</code> on it again. For a system install, you can also approve a new connection in the browser.</p>
</section>
{{template "bottom" .}}{{end}}

{{define "mcp"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>MCP Access</h2>
<p class="muted">Everything that can reach your history over MCP.</p>
</div></section>
{{if .Data.NewToken}}<section class="panel srv-once">
<h2>Your new token</h2>
<p class="muted">Copy it now. It is shown once and kept only as a hash.</p>
<code class="srv-code">{{.Data.NewToken}}</code>
<code class="srv-code">export BEACON_MCP_TOKEN="{{.Data.NewToken}}"
beacon mcp connect --url {{.Data.MCPURL}} --token-env BEACON_MCP_TOKEN</code>
</section>{{end}}
<section class="panel">
<h2>What Beacon MCP can access</h2>
<code class="srv-code">{{.Data.MCPURL}}</code>
<p class="muted"><strong>Read</strong> lets an agent search and read your sessions from every connected machine, your findings and your memory. <strong>Write</strong> also lets it share sessions, record feedback on findings, and file and review memory candidates. Neither lets it change your sessions, your devices, or anything on your machine.</p>
<p class="muted">On a connected device, <code>beacon mcp connect</code> registers this server in your agents as <code>beacon-managed</code>; your agent then signs in here in the browser.</p>
</section>
<section class="panel">
<h2>Connected apps</h2>
{{if .Data.Apps}}<div class="table-wrap"><table>
<thead><tr><th>App</th><th>Access</th><th>Connected</th><th>Last used</th><th></th></tr></thead>
<tbody>{{range .Data.Apps}}<tr>
<td>{{.Name}}</td><td>{{if .Write}}Read + write{{else}}Read{{end}}</td><td>{{date .Created}}</td><td>{{ago .LastUsed}}</td>
<td><form method="post" action="/dashboard/mcp" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="srv-danger" type="submit" name="action" value="disconnect">Disconnect</button></form></td>
</tr>{{end}}</tbody></table></div>{{else}}<p class="srv-empty">No app has signed in yet.</p>{{end}}
</section>
<section class="panel">
<h2>Access tokens</h2>
<form method="post" action="/dashboard/mcp" class="srv-form">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Name <input type="text" name="name" maxlength="100" placeholder="laptop" required></label>
<label>Access <select name="access"><option value="read">Read</option><option value="write">Read + write</option></select></label>
<label>Expires in days (0 for never) <input type="number" name="expires" min="0" max="366" value="90"></label>
<button class="srv-primary" type="submit" name="action" value="create">Create token</button>
</form>
{{if .Data.Tokens}}<div class="table-wrap"><table>
<thead><tr><th>Name</th><th>Token</th><th>Access</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
<tbody>{{range .Data.Tokens}}<tr>
<td>{{.Name}}</td><td>{{.Prefix}}…</td><td>{{if has .Scopes $.Data.Write}}Read + write{{else}}Read{{end}}</td><td>{{agoPtr .ExpiresAt}}</td><td>{{ago .LastUsedAt}}</td>
<td><form method="post" action="/dashboard/mcp" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="srv-danger" type="submit" name="action" value="revoke">Revoke</button></form></td>
</tr>{{end}}</tbody></table></div>{{else}}<p class="srv-empty">No token yet. <code>beacon mcp token create</code> on a signed-in machine makes a read-only one.</p>{{end}}
</section>
<section class="panel">
<h2>Agents on your devices</h2>
{{if .Data.Harnesses}}<p class="muted">Agents your connected devices have recorded. To give one Beacon MCP, run its command on that device.</p>
<ul class="srv-list">{{range .Data.Harnesses}}<li><div class="srv-row"><h3>{{.Name}}</h3>{{if .Harness}}<code>beacon mcp connect --harness {{.Harness}}</code>{{if not .Automatic}}<span class="muted">prints the steps; Beacon does not write this agent's config</span>{{end}}{{else}}<span class="muted">Beacon does not know how this agent configures MCP servers. Add {{$.Data.MCPURL}} by hand, with a token from above.</span>{{end}}</div></li>{{end}}</ul>
{{else}}<p class="srv-empty">No sessions have arrived yet.</p>{{end}}
</section>
{{template "bottom" .}}{{end}}

{{define "apikeys"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>API Keys</h2>
<p class="muted">A key lets CI and other headless machines publish shared traces with <code>beacon share</code>, without <code>beacon login</code>.</p>
</div></section>
{{if .Data.NewKey}}<section class="panel srv-once">
<h2>Your new key</h2>
<p class="muted">Copy it now. It is shown once and kept only as a hash. Store it as a secret; never commit it.</p>
<code class="srv-code">{{.Data.NewKey}}</code>
<code class="srv-code">export BEACON_API_URL={{.URL}}
export BEACON_API_KEY={{.Data.NewKey}}
beacon share --cwd . --json</code>
</section>{{end}}
<section class="panel">
<h2>Create an API key</h2>
<form method="post" action="/dashboard/api-keys" class="srv-form">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Name <input type="text" name="name" maxlength="100" placeholder="ci" required></label>
<label>Permission <select disabled><option>Publish shared traces</option></select></label>
<label>Expires in days (0 for never) <input type="number" name="expires" min="0" max="366" value="90"></label>
<button class="srv-primary" type="submit" name="action" value="create">Create key</button>
</form>
</section>
<section class="panel">
<h2>Your keys</h2>
{{if .Data.Keys}}<div class="table-wrap"><table>
<thead><tr><th>Name</th><th>Key</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
<tbody>{{range .Data.Keys}}<tr>
<td>{{.Name}}</td><td>{{.Prefix}}…</td><td>{{date .CreatedAt}}</td><td>{{agoPtr .ExpiresAt}}</td><td>{{ago .LastUsedAt}}</td>
<td><form method="post" action="/dashboard/api-keys" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="srv-danger" type="submit" name="action" value="revoke">Revoke</button></form></td>
</tr>{{end}}</tbody></table></div>{{else}}<p class="srv-empty">No key yet.</p>{{end}}
</section>
<section class="panel">
<h2>CLI sign-ins</h2>
{{if .Data.CLI}}<div class="table-wrap"><table>
<thead><tr><th>Client</th><th>Signed in</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
<tbody>{{range .Data.CLI}}<tr>
<td>{{.Name}}</td><td>{{date .CreatedAt}}</td><td>{{agoPtr .ExpiresAt}}</td><td>{{ago .LastUsedAt}}</td>
<td><form method="post" action="/dashboard/api-keys" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="srv-danger" type="submit" name="action" value="revoke">Sign out</button></form></td>
</tr>{{end}}</tbody></table></div>{{else}}<p class="srv-empty">No machine is signed in. Run <code>beacon login --auth-url {{.URL}}</code> on one.</p>{{end}}
</section>
{{template "bottom" .}}{{end}}

{{define "shared"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>Shared Traces</h2>
<p class="muted">Sessions published by link, with <code>beacon share</code>, auto-share, or your agent over MCP. Direct and public traces open for anyone who has the link; a private one opens only while you are signed in here.</p>
</div></section>
<section class="panel">
{{if .Data}}<div class="table-wrap"><table>
<thead><tr><th>Trace</th><th>Harness</th><th>Events</th><th>Views</th><th>Updated</th><th>Visibility</th><th></th></tr></thead>
<tbody>{{range .Data}}<tr>
<td><a href="{{.Link}}">{{if .Title}}{{.Title}}{{else}}{{.ExternalID}}{{end}}</a><br><span class="muted">{{.Link}}</span></td>
<td>{{.Harness}}</td><td>{{if eq .Source "session"}}live{{else}}{{.EventCount}}{{end}}</td><td>{{.Views}}</td><td>{{ago .UpdatedAt}}</td>
<td><form method="post" action="/dashboard/shared" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="external_id" value="{{.ExternalID}}">
<select name="visibility"><option value="direct"{{if eq .Visibility "direct"}} selected{{end}}>Direct</option><option value="public"{{if eq .Visibility "public"}} selected{{end}}>Public</option><option value="private"{{if eq .Visibility "private"}} selected{{end}}>Private</option></select>
<button type="submit" name="action" value="update">Save</button></form></td>
<td><form method="post" action="/dashboard/shared" class="srv-inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="external_id" value="{{.ExternalID}}"><button class="srv-danger" type="submit" name="action" value="unshare">Unshare</button></form></td>
</tr>{{end}}</tbody></table></div>{{else}}<p class="srv-empty">Nothing is shared yet. On a signed-in machine, <code>beacon share</code> publishes the session you are in.</p>{{end}}
</section>
{{template "bottom" .}}{{end}}

{{define "reviewPager"}}
{{if gt .Pages 1}}<nav class="review-pager" aria-label="Results pages">
{{if .Previous}}<a href="{{.First}}" aria-label="First page">First</a><a href="{{.Previous}}" rel="prev">Previous</a>{{end}}
<span>Page {{.Page}} of {{.Pages}}</span>
{{if .Next}}<a href="{{.Next}}" rel="next">Next</a><a href="{{.Last}}" aria-label="Last page">Last</a>{{end}}
</nav>{{end}}
{{end}}

{{define "findings"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>Findings</h2>
<p class="muted">{{.Data.Open}} open · {{.Data.Total}} total · {{.Data.Scan.Scanned}} events scanned</p>
</div></section>
<section class="panel review-panel">
<form method="get" action="/dashboard/findings" class="review-filters">
<label class="review-search"><span>Search findings</span><input type="search" name="q" placeholder="Search rule, agent, device or note" value="{{.Data.Search}}"></label>
<label><span>Severity</span><select name="severity">
<option value="">All severities</option>{{range $s := .Data.Severities}}<option value="{{$s}}"{{if eq $s $.Data.Severity}} selected{{end}}>{{$s}}</option>{{end}}
</select></label>
<label><span>Status</span><select name="status">
<option value="">All statuses</option>{{range $s := .Data.Statuses}}<option value="{{$s}}"{{if eq $s $.Data.Status}} selected{{end}}>{{$s}}</option>{{end}}
</select></label>
<label><span>Sort by</span><select name="sort">
<option value="">By priority</option><option value="severity"{{if eq .Data.Sort "severity"}} selected{{end}}>Highest severity</option>
<option value="newest"{{if eq .Data.Sort "newest"}} selected{{end}}>Newest first</option><option value="oldest"{{if eq .Data.Sort "oldest"}} selected{{end}}>Oldest first</option>
</select></label>
<button type="submit">Apply</button>
</form>
{{if .Data.Scan.Invalid}}<p class="srv-flash error">Rule files that could not load were left out. {{join .Data.Scan.Invalid ", "}}</p>{{end}}
<div class="review-toolbar">
{{if .Data.Findings}}<label id="select-page" hidden><input type="checkbox" id="select-findings"> Select page</label>
<form id="bulk-review" method="post" action="{{.Data.Pager.Current}}">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="bulk">
<span id="selected-count" role="status"></span>
<select required name="status" aria-label="Change selected status">
<option value="">Set status…</option><option value="resolved">Resolve</option><option value="dismissed">Dismiss</option><option value="open">Reopen</option>
</select>
<button class="srv-primary" type="submit">Update selected</button>
</form>{{end}}
{{if or .Data.Severity .Data.Status .Data.Sort .Data.Search}}<a href="/dashboard/findings">Clear filters</a>{{end}}
{{with .Data.Pager}}<span class="review-count">{{if .Total}}{{.Start}}–{{.End}} of {{.Total}}{{else}}0 results{{end}}</span>{{end}}
</div>
{{if .Data.Findings}}<ul class="srv-list review-list">
{{range $finding := .Data.Findings}}<li class="finding-row">
<input type="checkbox" name="id" value="{{.ID}}" form="bulk-review" aria-label="Select {{.Title}}">
<details class="review-item">
<summary>
<span class="srv-badge finding-severity {{.Severity}}">{{.Severity}}</span>
<span class="review-info"><strong>{{.Title}}</strong><span class="muted">{{if .Harness}}{{.Harness}} · {{end}}{{if .Device}}{{.Device}} · {{end}}{{day .At}}</span></span>
<span class="finding-status {{.Status}}">{{.Status}}</span>
</summary>
<div class="review-body">
<p>{{.Reason}}</p>
{{if .SessionID}}<a href="/session.html?id={{.SessionID}}">Open session</a>{{end}}
<details class="srv-evidence"><summary>Evidence ({{.Events}} event{{if ne .Events 1}}s{{end}})</summary>
<p class="muted">Rule <code>{{.RuleID}}</code> · finding <code>{{.ID}}</code></p>
{{if gt .Events (len .Evidence)}}<p>Showing the first {{len .Evidence}} events.</p>{{end}}
{{range .Evidence}}<code class="srv-code">{{day .Timestamp}}  {{.Action}}{{if .Tool}}  {{.Tool}}{{end}}{{if .File}}  {{.File}}{{end}}{{if .Command}}
{{.Command}}{{end}}</code>{{end}}
</details>
{{if .Note}}<p class="muted">Note · {{.Note}}</p>{{end}}
<form method="post" action="{{$.Data.Pager.Current}}" class="review-edit">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<label>Status<select name="status"><option value="">{{.Status}}</option>{{range $s := $.Data.Statuses}}{{if ne $s $finding.Status}}<option value="{{$s}}">{{$s}}</option>{{end}}{{end}}</select></label>
<label>Helpful<select name="helpful"><option value="">{{.Rating}}</option>{{if ne .Rating "Yes"}}<option value="yes">Yes</option>{{end}}{{if ne .Rating "No"}}<option value="no">No</option>{{end}}</select></label>
<label class="review-note">Note<input type="text" name="note" maxlength="2000" placeholder="Add or replace a note" aria-label="Review note"></label>
<button type="submit" class="srv-primary">Save review</button>
</form>
</div>
</details>
</li>{{end}}
</ul>{{else}}<p class="srv-empty">{{if .Data.Total}}No findings match these filters.{{else}}No findings recorded.{{end}}</p>{{end}}
{{template "reviewPager" .Data.Pager}}
</section>
{{if .ScriptNonce}}<script nonce="{{.ScriptNonce}}" src="/review.js"></script>{{end}}
{{template "bottom" .}}{{end}}

{{define "memory"}}{{template "top" .}}
<section class="dashboard-hero srv-memory-intro"><div>
<h2>Memory</h2>
<p class="muted">Review lessons from your sessions before agents can reuse them.</p>
</div>
<form class="srv-generate" method="post" action="{{.Data.ReviewURL}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="srv-primary" type="submit" name="action" value="generate">Generate candidates</button>
</form>
</section>
<nav class="view-links memory-views" aria-label="Memory views">
<a href="{{.Data.ReviewURL}}"{{if not .Data.View}} aria-current="page"{{end}}>Awaiting review ({{.Data.Awaiting}})</a>
<a href="{{.Data.ApprovedURL}}"{{if eq .Data.View "approved"}} aria-current="page"{{end}}>Approved ({{.Data.Approved}})</a>
<a href="{{.Data.HistoryURL}}"{{if eq .Data.View "history"}} aria-current="page"{{end}}>History</a>
</nav>
<section class="panel review-panel memory-panel">
<form method="get" action="/dashboard/memory" class="review-filters">
{{if .Data.View}}<input type="hidden" name="view" value="{{.Data.View}}">{{end}}
<label class="review-search"><span>Search memory</span><input type="search" name="q" value="{{.Data.Search}}" placeholder="Search lesson, tag or review reason"></label>
<label><span>Project</span><select name="project">
<option value="">All projects</option>
{{range .Data.Projects}}<option value="{{.}}"{{if eq . $.Data.Project}} selected{{end}}>{{.}}</option>{{end}}
</select></label>
<button type="submit">Apply</button>
{{if or .Data.Search .Data.Project}}<a href="{{.Data.ClearURL}}">Clear filters</a>{{end}}
</form>
{{if gt .Data.Pager.Pages 1}}<div class="review-toolbar"><span class="review-count">{{.Data.Pager.Start}}–{{.Data.Pager.End}} of {{.Data.Pager.Total}}</span></div>{{end}}
{{if .Data.Entries}}<ul class="srv-list review-list">
{{range .Data.Entries}}<li>
<details class="review-item">
<summary>
{{if .Action}}<span class="memory-action" data-action="{{.Action}}">{{.Action}}</span>{{end}}
<span class="review-info"><strong>{{.Title}}</strong>
<span class="muted">{{.Project}} · {{day .At}}{{if .Evidence}} · {{len .Evidence}} source{{if ne (len .Evidence) 1}}s{{end}}{{end}}</span></span>
<span class="srv-badge memory-kind">{{kindLabel .Kind}}</span>
</summary>
<div class="review-body">
{{if .Reason}}<p class="review-reason">{{.Reason}}</p>{{end}}
{{if .Applicability}}<p class="muted">{{.Applicability}}</p>{{end}}
{{if .Tags}}<p class="muted">Tags · {{join .Tags ", "}}</p>{{end}}
{{if not $.Data.View}}
<form method="post" action="{{$.Data.Pager.Current}}" class="srv-lesson">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<label><span>Lesson · Edit before approving</span>
<textarea name="body" rows="3" required>{{.Body}}</textarea></label>
{{template "memoryEvidence" .Evidence}}
<div class="srv-inline">
<input type="text" name="reason" maxlength="500" placeholder="Reason (optional)" aria-label="Reason for review">
<button class="srv-primary" type="submit" name="action" value="approve">Approve</button>
<button class="srv-danger" type="submit" name="action" value="reject" formnovalidate>Reject</button>
</div>
</form>
{{else}}
{{if .Body}}<div class="lesson-text">{{.Body}}</div>{{end}}
{{template "memoryEvidence" .Evidence}}
{{if eq $.Data.View "approved"}}
<form method="post" action="{{$.Data.Pager.Current}}" class="srv-inline">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<input type="text" name="reason" maxlength="500" placeholder="Reason for retirement" aria-label="Reason to retire" required>
<button class="srv-danger" type="submit" name="action" value="retire">Retire</button>
</form>
{{end}}
{{end}}
</div></details>
</li>{{end}}
</ul>{{else}}<p class="srv-empty">
{{if or .Data.Search .Data.Project}}No matches in this view. Try another search or clear the filters.
{{else if eq .Data.View "history"}}No memory activity yet. Proposals and review decisions will appear here.
{{else if .Data.View}}No approved lessons yet.
{{else}}No candidates awaiting review. Generate candidates from recorded sessions or ask a connected agent to draft a lesson.{{end}}
</p>{{end}}
{{template "reviewPager" .Data.Pager}}
</section>
{{template "bottom" .}}{{end}}

{{define "memoryEvidence"}}{{if .}}
<details class="srv-evidence"><summary>Evidence ({{len .}})</summary><ul>
{{range .}}<li><a href="/dashboard/memory?evidence={{.TraceID}}" target="_blank" rel="noopener">Open session</a>
{{.Summary}}
<details><summary>Source details</summary><code>{{.TraceID}}</code>
{{if .EventIDs}}<p>Source events · <code>{{join .EventIDs ", "}}</code></p>{{end}}</details>
</li>{{end}}
</ul></details>
{{end}}{{end}}

{{define "lenses"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>Lenses</h2>
<p class="muted">Focused views of one session. They open as tabs above a session's timeline. Install one on the server with <code>beacon lenses add</code>; a lens is code you trust with the trace data it is shown.</p>
</div></section>
<section class="panel">
{{if .Data}}<div class="srv-grid">{{range .Data}}<div class="srv-card">
<h3>{{.Title}}</h3>
<p class="muted">{{.Description}}</p>
<p><span class="srv-badge">{{if .Source}}{{.Source}}{{else}}built-in{{end}}</span> <code>{{.ID}}</code></p>
</div>{{end}}</div>{{else}}<p class="srv-empty">No lenses.</p>{{end}}
</section>
{{template "bottom" .}}{{end}}

{{define "trace"}}{{template "top" .}}
<section class="dashboard-hero"><div>
<h2>{{.Title}}</h2>
<p class="muted">{{.Data.Harness}}{{if .Data.Model}} · {{.Data.Model}}{{end}}{{if .Data.Project}} · {{.Data.Project}}{{end}}{{if .Data.Started}} · {{day .Data.Started}}{{end}} · {{.Data.Events}} events · <span class="srv-badge">{{.Data.Trace.Visibility}}</span> · <a href="{{.Data.JSON}}">beacon.trace.v1 JSON</a></p>
</div></section>
<section class="panel">
{{if .Data.Messages}}{{range .Data.Messages}}<article class="srv-msg {{.Role}}">
<header><strong>{{.Role}}</strong>{{if .Model}}<span>{{.Model}}</span>{{end}}<span>{{day .Time}}</span></header>
{{if .Text}}<pre class="srv-text">{{.Text}}</pre>{{end}}
{{range .Parts}}<details><summary>{{.Label}}</summary><pre class="srv-code">{{.Body}}</pre></details>{{end}}
</article>{{end}}
{{if .Data.Cut}}<p class="muted">This trace is longer than what is shown here. The JSON holds all of it.</p>{{end}}
{{else}}<p class="srv-empty">This trace has no messages yet.</p>{{end}}
</section>
{{template "bottom" .}}{{end}}
`
