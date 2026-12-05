// Package repolint holds checks on the repository itself (workflows, packaging pins, manifests and
// the agent instruction files) that used to live only as prose in CLAUDE.md. It has no code: its
// tests read files relative to the repository root. Go does not record files outside the module
// as test inputs, so run these with -count=1 after editing a workflow or instruction file.
package repolint
