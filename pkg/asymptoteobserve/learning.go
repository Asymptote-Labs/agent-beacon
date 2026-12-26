package asymptoteobserve

const LearningSchemaVersion = "beacon.learning.v1"

const (
	LearningEvaluationStatusDryRun    = "dry_run"
	LearningEvaluationStatusCompleted = "completed"
	LearningEvaluationStatusFailed    = "failed"
)

const (
	LearningCandidateStateCandidate  = "candidate"
	LearningCandidateStateApproved   = "approved"
	LearningCandidateStateRejected   = "rejected"
	LearningCandidateStateSuperseded = "superseded"
)

const (
	LearningMemoryKindWorkflow         = "workflow"
	LearningMemoryKindCorrection       = "correction"
	LearningMemoryKindDebuggingPattern = "debugging_pattern"
	LearningMemoryKindGotcha           = "gotcha"
	LearningMemoryKindConvention       = "convention"
)

type LearningProjectV1 struct {
	ID        string `json:"id"`
	Path      string `json:"path,omitempty"`
	RemoteURL string `json:"remote_url,omitempty"`
	Branch    string `json:"branch,omitempty"`
}

type LearningTraceRefV1 struct {
	ID       string             `json:"id"`
	Title    string             `json:"title,omitempty"`
	Harness  TraceHarnessV1     `json:"harness"`
	Session  *TraceSessionV1    `json:"session,omitempty"`
	Repo     *TraceRepositoryV1 `json:"repository,omitempty"`
	EventIDs []string           `json:"event_ids,omitempty"`
}

type LearningEvaluationQuestionV1 struct {
	ID          string  `json:"id"`
	Prompt      string  `json:"prompt"`
	Probability float64 `json:"probability"`
	Confidence  float64 `json:"confidence,omitempty"`
	Reason      string  `json:"reason,omitempty"`
}

type LearningEvaluationV1 struct {
	SchemaVersion   string                         `json:"schema_version"`
	ID              string                         `json:"id"`
	Status          string                         `json:"status"`
	CreatedAt       string                         `json:"created_at"`
	UpdatedAt       string                         `json:"updated_at"`
	Project         LearningProjectV1              `json:"project"`
	RubricVersion   string                         `json:"rubric_version"`
	RubricHash      string                         `json:"rubric_hash"`
	Evaluator       string                         `json:"evaluator"`
	EvaluatorModel  string                         `json:"evaluator_model,omitempty"`
	DryRun          bool                           `json:"dry_run,omitempty"`
	Trace           LearningTraceRefV1             `json:"trace"`
	Questions       []LearningEvaluationQuestionV1 `json:"questions,omitempty"`
	Score           float64                        `json:"score,omitempty"`
	CostEstimateUSD float64                        `json:"cost_estimate_usd,omitempty"`
	Usage           *LearningEvaluationUsageV1     `json:"usage,omitempty"`
	Error           string                         `json:"error,omitempty"`
}

type LearningEvaluationUsageV1 struct {
	InputTokens         int64   `json:"input_tokens,omitempty"`
	OutputTokens        int64   `json:"output_tokens,omitempty"`
	CostUSD             float64 `json:"cost_usd,omitempty"`
	CreditsRemainingUSD float64 `json:"credits_remaining_usd,omitempty"`
}

type LearningEvidenceV1 struct {
	TraceID     string   `json:"trace_id"`
	EventIDs    []string `json:"event_ids,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Redacted    bool     `json:"redacted,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	ContentHash string   `json:"content_hash,omitempty"`
}

// LearningSessionRefV1 names one harness session that contributed to a generated
// candidate. Harness is the harness family, so two capture surfaces of one runtime
// do not make one session look like two.
type LearningSessionRefV1 struct {
	Harness string `json:"harness"`
	ID      string `json:"id"`
}

type LearningCandidateV1 struct {
	SchemaVersion      string                 `json:"schema_version"`
	ID                 string                 `json:"id"`
	MemoryID           string                 `json:"memory_id,omitempty"`
	State              string                 `json:"state"`
	Kind               string                 `json:"kind"`
	Title              string                 `json:"title"`
	Body               string                 `json:"body"`
	Applicability      string                 `json:"applicability,omitempty"`
	Tags               []string               `json:"tags,omitempty"`
	Project            LearningProjectV1      `json:"project"`
	SourceEvaluationID string                 `json:"source_evaluation_id,omitempty"`
	Source             string                 `json:"source,omitempty"`
	Signature          string                 `json:"signature,omitempty"`
	Sessions           []LearningSessionRefV1 `json:"sessions,omitempty"`
	OccurrenceCount    int                    `json:"occurrence_count,omitempty"`
	SessionCount       int                    `json:"session_count,omitempty"`
	DistinctDays       int                    `json:"distinct_days,omitempty"`
	Evidence           []LearningEvidenceV1   `json:"evidence"`
	CreatedAt          string                 `json:"created_at"`
	UpdatedAt          string                 `json:"updated_at"`
	ApprovedAt         string                 `json:"approved_at,omitempty"`
	RejectedAt         string                 `json:"rejected_at,omitempty"`
	SupersededAt       string                 `json:"superseded_at,omitempty"`
	SupersededBy       string                 `json:"superseded_by,omitempty"`
	ReviewReason       string                 `json:"review_reason,omitempty"`
}

type LearningMemoryV1 struct {
	SchemaVersion string               `json:"schema_version"`
	ID            string               `json:"id"`
	CandidateID   string               `json:"candidate_id"`
	Kind          string               `json:"kind"`
	Title         string               `json:"title"`
	Body          string               `json:"body"`
	Applicability string               `json:"applicability,omitempty"`
	Tags          []string             `json:"tags,omitempty"`
	Project       LearningProjectV1    `json:"project"`
	Evidence      []LearningEvidenceV1 `json:"evidence"`
	CreatedAt     string               `json:"created_at"`
	UpdatedAt     string               `json:"updated_at"`
	SupersededBy  string               `json:"superseded_by,omitempty"`
	RetiredAt     string               `json:"retired_at,omitempty"`
	RetiredReason string               `json:"retired_reason,omitempty"`
	// LineageID names every version of one memory: the ID of its first version. Version counts
	// them from 1, and PreviousVersionID is the version this one replaced. A memory written
	// before versions existed carries none of the three and is version 1 of a lineage named by
	// its own ID (LearningMemoryLineage). Only the latest version of a lineage has no
	// SupersededBy.
	LineageID         string `json:"lineage_id,omitempty"`
	Version           int    `json:"version,omitempty"`
	PreviousVersionID string `json:"previous_version_id,omitempty"`
	// EditReason is why this version was written, as given to beacon memory edit.
	EditReason string `json:"edit_reason,omitempty"`
}

// LearningMemoryLineage returns the lineage and version of a memory, reading a memory written
// before versions existed as version 1 of a lineage named by its own ID.
func LearningMemoryLineage(m LearningMemoryV1) (lineageID string, version int) {
	lineageID, version = m.LineageID, m.Version
	if lineageID == "" {
		lineageID = m.ID
	}
	if version < 1 {
		version = 1
	}
	return lineageID, version
}

type LearningStatusV1 struct {
	SchemaVersion    string `json:"schema_version"`
	Path             string `json:"path"`
	Evaluations      int    `json:"evaluations"`
	Candidates       int    `json:"candidates"`
	ApprovedMemories int    `json:"approved_memories"`
	SizeBytes        int64  `json:"size_bytes"`
}
