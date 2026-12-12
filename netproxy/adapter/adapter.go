// Package adapter holds what the per-app adapters make of the traffic the proxy decrypts: the
// prompts people send and the replies they get, independent of any app's wire format.
package adapter

import (
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Source is where a turn came from: the app's connection as the proxy saw it.
type Source struct {
	// Harness is the Beacon harness name of the app: the vendor's desktop app, or its site in a
	// browser ("claude_desktop", "claude_web").
	Harness string
	// Provider is the model provider the app talks to, in OpenTelemetry's gen_ai.provider.name
	// vocabulary ("anthropic", "openai").
	Provider string
	// Host is the host the app's connection was opened for.
	Host string
	// Peer is the program and account that opened the connection.
	Peer proxy.Peer
	// ClientVersion is the version the app reports for itself, when it sends one.
	ClientVersion string
}

// Prompt is a message a person sent.
type Prompt struct {
	// Conversation is the app's id for the conversation.
	Conversation string
	// ID is the app's id for this message, which names the turn it starts.
	ID string
	// Text is what the person wrote.
	Text string
	// Model is the model the app asked for, when it named one.
	Model string
	// Meeting is the meeting the prompt asks about, for a meeting-notes app.
	Meeting *Meeting
	Time    time.Time
}

// Meeting is what identifies the meeting a turn is about: never its transcript or notes.
type Meeting struct {
	ID           string
	Title        string
	Start        string
	Participants []string
}

// Reply is the assistant's finished answer to a Prompt.
type Reply struct {
	Conversation string
	// Prompt is the ID of the prompt this answers.
	Prompt string
	// ID is the app's id for the reply message.
	ID string
	// Text is the answer, its text blocks in order.
	Text string
	// Reasoning is what the app shows of the model's thinking, in order: summaries, for apps
	// that summarize it.
	Reasoning []string
	// Tools are the tools the model used while answering, in order.
	Tools []ToolCall
	Model string
	// Meeting is the meeting the turn is about, as the prompt named it.
	Meeting *Meeting
	Time    time.Time
}

// ToolCall is a tool the model used while answering.
type ToolCall struct {
	// ID is the app's id for the call.
	ID   string
	Name string
	// Input is what the app shows of the call's input, such as a search's query.
	Input string
}

// Sink receives turns as an adapter completes them. Its methods are called from the proxy's
// relay, so they must return quickly.
type Sink interface {
	Prompt(src Source, p Prompt)
	Reply(src Source, r Reply)
	// Unrecorded is told of a chat request or reply the adapter relayed but could not read, so its
	// turn goes unrecorded. why is one of the Why values.
	Unrecorded(src Source, why string)
}

// Why an adapter could not read a chat request or reply.
const (
	// WhyUnreadable is traffic that does not decode as the app's format: most often the vendor
	// has changed it.
	WhyUnreadable = "unreadable"
	// WhyUnsupportedEncoding is traffic compressed with an encoding the adapter does not decode.
	WhyUnsupportedEncoding = "unsupported_encoding"
)
