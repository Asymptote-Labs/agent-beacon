package launchd

import (
	"errors"
	"testing"
)

// A process launchd did not start, as every test is, has no sockets to take over.
func TestListenersOutsideLaunchd(t *testing.T) {
	if _, err := Listeners("Listener"); !errors.Is(err, ErrNotLaunched) {
		t.Fatalf("Listeners = %v, want ErrNotLaunched", err)
	}
}
