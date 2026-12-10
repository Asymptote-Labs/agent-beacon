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

// maxMeetingParticipants bounds the participants one event names.
const maxMeetingParticipants = 64

// sanitizeMeeting gives a meeting's strings, which the app wrote from a calendar, the raw-attribute
// limit and secret redaction, and bounds its participants. It copies the block, so another event
// that shares it keeps its own.
func sanitizeMeeting(m *MeetingInfo, redact bool) *MeetingInfo {
	out := *m
	out.ID = CleanString(m.ID, DefaultRawStringLimit, redact)
	out.Title = CleanString(m.Title, DefaultRawStringLimit, redact)
	out.Start = CleanString(m.Start, DefaultRawStringLimit, redact)
	out.Participants = nil
	for _, p := range m.Participants {
		if len(out.Participants) == maxMeetingParticipants {
			break
		}
		if p = CleanString(p, DefaultRawStringLimit, redact); p != "" {
			out.Participants = append(out.Participants, p)
		}
	}
	return &out
}
