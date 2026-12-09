package learning

import (
	"fmt"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The values a record can hold, and so the only values a list filter can match. The store compares
// a filter as given, so the List methods reject any other value rather than answer with nothing.
var (
	MemoryKinds = []string{
		asymptoteobserve.LearningMemoryKindWorkflow,
		asymptoteobserve.LearningMemoryKindCorrection,
		asymptoteobserve.LearningMemoryKindDebuggingPattern,
		asymptoteobserve.LearningMemoryKindGotcha,
		asymptoteobserve.LearningMemoryKindConvention,
	}
	CandidateStates = []string{
		asymptoteobserve.LearningCandidateStateCandidate,
		asymptoteobserve.LearningCandidateStateApproved,
		asymptoteobserve.LearningCandidateStateRejected,
		asymptoteobserve.LearningCandidateStateSuperseded,
	}
	// EvaluationStatuses are the statuses a stored evaluation can have. A dry run only builds
	// previews, so it is never stored.
	EvaluationStatuses = []string{
		asymptoteobserve.LearningEvaluationStatusCompleted,
		asymptoteobserve.LearningEvaluationStatusFailed,
	}
)

// ValidMemoryKind reports whether kind is one of the memory kinds Beacon defines.
func ValidMemoryKind(kind string) bool {
	return slices.Contains(MemoryKinds, kind)
}

// FilterError reports a list filter value no record can have.
type FilterError struct {
	Filter string
	Value  string
	Valid  []string
}

func (e *FilterError) Error() string {
	return fmt.Sprintf("%s must be one of %s, not %q", e.Filter, strings.Join(e.Valid, ", "), e.Value)
}

// checkFilter rejects a filter value outside valid. An empty value filters nothing.
func checkFilter(filter, value string, valid []string) error {
	if value == "" || slices.Contains(valid, value) {
		return nil
	}
	return &FilterError{Filter: filter, Value: value, Valid: valid}
}

func unknownMemoryKind(kind string) error {
	return fmt.Errorf("unknown memory kind %q (want one of %s)", kind, strings.Join(MemoryKinds, ", "))
}
