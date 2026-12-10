package asymptoteobserve

// PrepareEventForWrite is event as a runtime-log writer writes its line: its category filled from
// its action where the writer gave none (InferEventCategory), its action named (StampAction), then
// sanitized (SanitizeEventWith). Every writer of a line prepares it here, once, so one action has
// one category whichever path wrote it, and the action is named from the event as the runtime
// reported it, before a cut or a redaction can change the ids it is named by. Code that sanitizes
// an event it does not write (a reader, a share bundle, a handoff brief) calls SanitizeEventWith
// and adds no action.
func PrepareEventForWrite(event Event, maxBytes int, opts EventSanitizeOptions) Event {
	if event.Event.Category == "" {
		event.Event.Category = InferEventCategory(event.Event.Action)
	}
	StampAction(&event)
	return SanitizeEventWith(event, maxBytes, opts)
}
