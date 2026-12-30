package asymptoteobserve

import "strings"

// Actions of the events about network connections. Only Beacon writes them (IsBeaconOnlyAction): a
// connection's process, session and decision are what Beacon found out, never what a sender states.
const (
	// ActionNetworkConnection records one connection an agent or a command it ran asked for, and what
	// became of it.
	ActionNetworkConnection = "network.connection"
	// ActionNetworkNameMismatch records a TLS connection that named another host (network.server_name)
	// than the one asked for (network.host).
	ActionNetworkNameMismatch = "network.name_mismatch"
)

// Values of network.decision: what was decided about a connection.
const (
	NetworkAllowed = "allowed"
	NetworkBlocked = "blocked"
	// NetworkWouldBlock is a connection that was allowed and that a rule in monitor mode matched.
	NetworkWouldBlock = "would_block"
)

// Values of network.actor: who made a connection.
const (
	NetworkActorAgent = "agent"
	// NetworkActorCommand is a process the agent started, and what that started.
	NetworkActorCommand = "command"
	NetworkActorUnknown = "unknown"
)

// Values of network.attribution where the actor and session are known. Any other value says why they
// are not.
const (
	NetworkVerified = "verified"
	// NetworkClaimed is an agent that could be a command in disguise.
	NetworkClaimed = "claimed"
)

// Values of network.inspection: how much of a connection was readable.
const (
	// NetworkTunneled is bytes carried unread, as TLS is: such an event has no method and no path.
	NetworkTunneled  = "tunneled"
	NetworkPlain     = "plain"
	NetworkDecrypted = "decrypted"
)

func sanitizeNetwork(n *NetworkInfo, clean func(string) string) {
	if n == nil {
		return
	}
	for _, s := range []*string{&n.Transport, &n.Host, &n.Decision, &n.Actor, &n.Attribution, &n.Inspection, &n.Method, &n.ServerName} {
		*s = clean(*s)
	}
	// A query string is where credentials are most often put, so none is kept, whoever wrote it.
	path, _, _ := strings.Cut(n.Path, "?")
	n.Path = clean(path)
	if n.Protocol != nil {
		n.Protocol.Name = clean(n.Protocol.Name)
		n.Protocol.Version = clean(n.Protocol.Version)
	}
}
