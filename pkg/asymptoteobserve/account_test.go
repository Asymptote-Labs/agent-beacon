package asymptoteobserve

import "testing"

func TestRecordAsNamesTheAccountUntilRestored(t *testing.T) {
	own := ProcessUser()
	person := UserInfo{Name: "rsarkar", UID: "1001"}
	restore := RecordAs(person)
	if got := ProcessUser(); got != person {
		t.Fatalf("ProcessUser under RecordAs = %+v, want %+v", got, person)
	}
	if got := NewEvent(NewEventOptions{Action: "prompt.submitted"}).User; got != person {
		t.Fatalf("NewEvent user under RecordAs = %+v, want %+v", got, person)
	}
	inner := RecordAs(UserInfo{Name: "other", UID: "1002"})
	inner()
	if got := ProcessUser(); got != person {
		t.Fatalf("after the inner restore ProcessUser = %+v, want %+v", got, person)
	}
	restore()
	if got := ProcessUser(); got != own {
		t.Fatalf("after restore ProcessUser = %+v, want the process's own %+v", got, own)
	}
}
