package sysacl

import (
	"strings"
	"testing"
)

// A file of secrets may be read by its owner and the administrators only: any other grant of read,
// write or re-permission exposes it, and an entry this package cannot read is not trusted.
func TestExposedTo(t *testing.T) {
	owner := "S-1-5-21-1-2-3-1002"
	private := []ACE{
		{Type: aceTypeAllowed, Mask: fileAllAccess, SID: sidSystem},
		{Type: aceTypeAllowed, Mask: fileAllAccess, SID: sidAdministrators},
	}
	with := func(extra ...ACE) []ACE { return append(append([]ACE{}, private...), extra...) }
	for _, tc := range []struct {
		name string
		obj  Object
		want []string
	}{
		{"administrators only", Object{Owner: sidAdministrators, DACL: private}, nil},
		{"its owner", Object{Owner: owner, DACL: with(ACE{Type: aceTypeAllowed, Mask: fileAllAccess, SID: owner})}, nil},
		{"users may read", Object{Owner: sidAdministrators, DACL: with(ACE{Type: aceTypeAllowed, Mask: readExecute, SID: sidUsers})}, []string{sidUsers}},
		{"generic read", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Mask: genericRead, SID: sidEveryone}}}, []string{sidEveryone}},
		{"another account may append", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Mask: fileAppendData, SID: someUser}}}, []string{someUser}},
		{"attributes only", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Mask: fileReadAttributes | readControl, SID: sidUsers}}}, nil},
		{"inherit-only is for children", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Flags: aceInheritOnly | aceObjectInherit, Mask: fileAllAccess, SID: sidUsers}}}, nil},
		{"deny", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeDenied, Mask: fileAllAccess, SID: sidEveryone}}}, nil},
		{"unmodelled entry", Object{Owner: sidAdministrators, DACL: []ACE{{Type: 9, Mask: fileReadData}}}, []string{"unrecognized"}},
		{"null DACL", Object{Owner: sidAdministrators, NullDACL: true}, []string{sidEveryone}},
	} {
		if got := ExposedTo(tc.obj, owner); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("%s: ExposedTo = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWritableBy(t *testing.T) {
	owner := "S-1-5-21-1-2-3-1002"
	private := []ACE{
		{Type: aceTypeAllowed, Mask: fileAllAccess, SID: sidSystem},
		{Type: aceTypeAllowed, Mask: fileAllAccess, SID: sidAdministrators},
	}
	with := func(extra ...ACE) []ACE { return append(append([]ACE{}, private...), extra...) }
	for _, tc := range []struct {
		name string
		obj  Object
		want []string
	}{
		{"administrators only", Object{Owner: sidAdministrators, DACL: private}, nil},
		{"users read-only allowed", Object{Owner: sidAdministrators, DACL: with(ACE{Type: aceTypeAllowed, Mask: readExecute, SID: sidUsers})}, nil},
		{"its owner may write", Object{Owner: owner, DACL: with(ACE{Type: aceTypeAllowed, Mask: fileAllAccess, SID: owner})}, nil},
		{"users may write", Object{Owner: sidAdministrators, DACL: with(ACE{Type: aceTypeAllowed, Mask: fileWriteData, SID: sidUsers})}, []string{sidUsers}},
		{"another account may append", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Mask: fileAppendData, SID: someUser}}}, []string{someUser}},
		{"another account may delete", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Mask: accessDelete, SID: someUser}}}, []string{someUser}},
		{"inherit-only is for children", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeAllowed, Flags: aceInheritOnly | aceObjectInherit, Mask: fileAllAccess, SID: sidUsers}}}, nil},
		{"deny", Object{Owner: sidAdministrators, DACL: []ACE{{Type: aceTypeDenied, Mask: fileAllAccess, SID: sidEveryone}}}, nil},
		{"unmodelled entry", Object{Owner: sidAdministrators, DACL: []ACE{{Type: 9, Mask: fileReadData}}}, []string{"unrecognized"}},
		{"null DACL", Object{Owner: sidAdministrators, NullDACL: true}, []string{sidEveryone}},
	} {
		if got := WritableBy(tc.obj, owner); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("%s: WritableBy = %v, want %v", tc.name, got, tc.want)
		}
	}
}
