package asymptoteobserve

import "testing"

func TestNamespacedUUIDIsVersion5(t *testing.T) {
	// RFC 4122's DNS namespace and the name every v5 implementation is checked against.
	dns := [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	if got, want := NamespacedUUID(dns, "www.example.com"), "2ed6657d-e927-568b-95e1-2665a8aea6a2"; got != want {
		t.Fatalf("NamespacedUUID = %s, want %s", got, want)
	}
}

// Every id Beacon has already written must keep its value when its builder moves here.
func TestNamespacedUUIDKeepsExistingIDs(t *testing.T) {
	if got, want := NamespacedUUID(eventIDNamespace, "call"+"session:tool-1"), DerivedUUID("call", "session:tool-1"); got != want {
		t.Fatalf("NamespacedUUID = %s, DerivedUUID = %s", got, want)
	}
	// localingest's scoped ids hash the account, a 0 byte and the sender's id.
	scoped := [16]byte{0x6b, 0x2d, 0x1f, 0x9a, 0x4c, 0x37, 0x4e, 0x0b, 0x9f, 0x51, 0x8e, 0x2a, 0x77, 0xc3, 0x05, 0xd4}
	if got, want := NamespacedUUID(scoped, "501\x00chosen-id"), "ae4993bf-2652-58de-99e7-6b7db121bc52"; got != want {
		t.Fatalf("scoped id = %s, want %s", got, want)
	}
}

func TestFirstNonEmpty(t *testing.T) {
	if got := FirstNonEmpty("", "  ", "\t s1 \n", "s2"); got != "s1" {
		t.Fatalf("FirstNonEmpty = %q, want the first non-blank value trimmed", got)
	}
	if got := FirstNonEmpty(" ", ""); got != "" {
		t.Fatalf("FirstNonEmpty of blanks = %q", got)
	}
}
