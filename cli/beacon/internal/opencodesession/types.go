package opencodesession

type SourceKind string

const (
	SourceSQLite SourceKind = "sqlite"
	SourceLegacy SourceKind = "legacy"
)

type TraceRef struct {
	ID               string
	Kind             SourceKind
	SourcePath       string
	Title            string
	Preview          string
	Directory        string
	UpdatedAtUnixMS  int64
	CreatedAtUnixMS  int64
	SizeBytes        int64
	RelatedTo        string
	RelationshipType string
}

type Record struct {
	Order    int
	NativeID string
	// MessageID is the OpenCode message the record came from: a user message's id names its
	// prompt, an assistant message's its model request.
	MessageID   string
	TimestampMS int64
	Type        string

	Role    string
	Content string
	ModelID string

	ToolName string
	CallID   string
	Args     map[string]interface{}
	Output   interface{}
	Status   string

	Tokens *TokenUsage
	Raw    map[string]interface{}
}

type TokenUsage struct {
	Input      int64
	Output     int64
	Reasoning  int64
	CacheRead  int64
	CacheWrite int64
	// Total is OpenCode's tokens.total, the provider's own count of every
	// input and output token. It is kept only to tell which way Output was
	// stored (asymptoteobserve.OpenCodeOutputTokens); zero when the message carried none.
	Total   int64
	CostUSD float64
}
