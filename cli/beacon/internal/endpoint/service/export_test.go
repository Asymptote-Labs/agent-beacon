package service

// Exported for the external tests in this directory, which import packages that import this one
// (netd) to check what is rendered from their specs.

// ForwarderPlistForTest is forwarderPlist.
var ForwarderPlistForTest = forwarderPlist

// ForwarderRegistrationForTest is what WriteUnit registers with the Windows Service Control
// Manager for m.
func ForwarderRegistrationForTest(m ForwarderManager, program, configPath string) scmRegistration {
	return m.scmService(program, configPath).registration()
}
