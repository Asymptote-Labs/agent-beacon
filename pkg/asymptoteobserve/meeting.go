package asymptoteobserve

// MeetingInfo is the meeting an event is about, for apps that answer questions about a meeting
// (a meeting-notes app). It carries what identifies the meeting, never its transcript or notes.
type MeetingInfo struct {
	// ID is the app's id for the meeting's document.
	ID string `json:"id,omitempty"`
	// Title is the meeting's title, as its calendar event names it.
	Title string `json:"title,omitempty"`
	// Start is when the meeting began, as the app gives it.
	Start string `json:"start,omitempty"`
	// Participants are the meeting's participants, as the app names them.
	Participants []string `json:"participants,omitempty"`
}
