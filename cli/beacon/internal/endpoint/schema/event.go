package schema

import "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

const (
	Vendor        = asymptoteobserve.Vendor
	Product       = asymptoteobserve.Product
	SchemaVersion = asymptoteobserve.SchemaVersion
)

// TimestampFormat, FormatTimestamp and ParseTimestamp are the canonical event
// timestamp layout and its reader/writer. Re-exported so nothing in the CLI has to
// hand-roll a layout string and drift from what the writers emit.
const TimestampFormat = asymptoteobserve.TimestampFormat

var (
	FormatTimestamp = asymptoteobserve.FormatTimestamp
	ParseTimestamp  = asymptoteobserve.ParseTimestamp
)

type Severity = asymptoteobserve.Severity

const (
	SeverityInfo     = asymptoteobserve.SeverityInfo
	SeverityLow      = asymptoteobserve.SeverityLow
	SeverityMedium   = asymptoteobserve.SeverityMedium
	SeverityHigh     = asymptoteobserve.SeverityHigh
	SeverityCritical = asymptoteobserve.SeverityCritical
)

type Origin = asymptoteobserve.Origin

// Provenance markers, re-exported so code in this module uses the same spellings as the hook
// adapter and the collector exporter rather than bare string literals. See
// pkg/asymptoteobserve/provenance.go for what each one means.
const (
	CollectionMethodHook    = asymptoteobserve.CollectionMethodHook
	CollectionMethodOTLP    = asymptoteobserve.CollectionMethodOTLP
	CollectionMethodPlugin  = asymptoteobserve.CollectionMethodPlugin
	CollectionMethodPoll    = asymptoteobserve.CollectionMethodPoll
	CollectionMethodGateway = asymptoteobserve.CollectionMethodGateway
	CollectionMethodProxy   = asymptoteobserve.CollectionMethodProxy

	FidelityObserved = asymptoteobserve.FidelityObserved
	FidelityInferred = asymptoteobserve.FidelityInferred
)

const (
	OriginLocal = asymptoteobserve.OriginLocal
	OriginCloud = asymptoteobserve.OriginCloud
	OriginCI    = asymptoteobserve.OriginCI
)

const (
	AttributeOrigin        = asymptoteobserve.AttributeOrigin
	AttributeRunProvider   = asymptoteobserve.AttributeRunProvider
	AttributeRunID         = asymptoteobserve.AttributeRunID
	AttributeRunAttempt    = asymptoteobserve.AttributeRunAttempt
	AttributeRunWorkflow   = asymptoteobserve.AttributeRunWorkflow
	AttributeRunJob        = asymptoteobserve.AttributeRunJob
	AttributeRunEventName  = asymptoteobserve.AttributeRunEventName
	AttributeRunCommit     = asymptoteobserve.AttributeRunCommit
	AttributeRunRepository = asymptoteobserve.AttributeRunRepository
	AttributeRunBranch     = asymptoteobserve.AttributeRunBranch
	AttributeRunPR         = asymptoteobserve.AttributeRunPR
	AttributeRunPRNumber   = asymptoteobserve.AttributeRunPRNumber
	AttributeRunActor      = asymptoteobserve.AttributeRunActor
	AttributeRunEphemeral  = asymptoteobserve.AttributeRunEphemeral
)

type EventInfo = asymptoteobserve.EventInfo
type EndpointInfo = asymptoteobserve.EndpointInfo
type UserInfo = asymptoteobserve.UserInfo
type HarnessInfo = asymptoteobserve.HarnessInfo
type SessionInfo = asymptoteobserve.SessionInfo
type TraceInfo = asymptoteobserve.TraceInfo
type ErrorInfo = asymptoteobserve.ErrorInfo
type JSONRPCInfo = asymptoteobserve.JSONRPCInfo
type JSONRPCRequestInfo = asymptoteobserve.JSONRPCRequestInfo
type JSONRPCProtocolInfo = asymptoteobserve.JSONRPCProtocolInfo
type NetworkInfo = asymptoteobserve.NetworkInfo
type NetworkProtocolInfo = asymptoteobserve.NetworkProtocolInfo
type RPCInfo = asymptoteobserve.RPCInfo
type RPCResponseInfo = asymptoteobserve.RPCResponseInfo
type RunInfo = asymptoteobserve.RunInfo
type ToolInfo = asymptoteobserve.ToolInfo
type FileInfo = asymptoteobserve.FileInfo
type CommandInfo = asymptoteobserve.CommandInfo
type MCPInfo = asymptoteobserve.MCPInfo
type MCPMethodInfo = asymptoteobserve.MCPMethodInfo
type MCPProtocolInfo = asymptoteobserve.MCPProtocolInfo
type MCPResourceInfo = asymptoteobserve.MCPResourceInfo
type MCPSessionInfo = asymptoteobserve.MCPSessionInfo
type ApprovalInfo = asymptoteobserve.ApprovalInfo
type HandoffInfo = asymptoteobserve.HandoffInfo
type ShareInfo = asymptoteobserve.ShareInfo
type VCSInfo = asymptoteobserve.VCSInfo
type VCSRefInfo = asymptoteobserve.VCSRefInfo
type VCSRefHeadInfo = asymptoteobserve.VCSRefHeadInfo
type VCSRepositoryInfo = asymptoteobserve.VCSRepositoryInfo
type VCSRepositoryURLInfo = asymptoteobserve.VCSRepositoryURLInfo
type VCSAttributionInfo = asymptoteobserve.VCSAttributionInfo
type VCSHookInfo = asymptoteobserve.VCSHookInfo
type PolicyInfo = asymptoteobserve.PolicyInfo
type PromptInfo = asymptoteobserve.PromptInfo
type SystemContextInfo = asymptoteobserve.SystemContextInfo
type SkillRefInfo = asymptoteobserve.SkillRefInfo
type ContentInfo = asymptoteobserve.ContentInfo
type DestinationInfo = asymptoteobserve.DestinationInfo
type HealthInfo = asymptoteobserve.HealthInfo
type ServerInfo = asymptoteobserve.ServerInfo
type GenAIInfo = asymptoteobserve.GenAIInfo
type GenAIAgentInfo = asymptoteobserve.GenAIAgentInfo
type GenAIContextInfo = asymptoteobserve.GenAIContextInfo
type GenAIConversationInfo = asymptoteobserve.GenAIConversationInfo
type GenAIDataSourceInfo = asymptoteobserve.GenAIDataSourceInfo
type GenAIEmbeddingsInfo = asymptoteobserve.GenAIEmbeddingsInfo
type GenAIEvaluationInfo = asymptoteobserve.GenAIEvaluationInfo
type GenAIEvaluationScoreInfo = asymptoteobserve.GenAIEvaluationScoreInfo
type GenAIInputInfo = asymptoteobserve.GenAIInputInfo
type GenAIOperationInfo = asymptoteobserve.GenAIOperationInfo
type GenAIOutputInfo = asymptoteobserve.GenAIOutputInfo
type GenAIPromptInfo = asymptoteobserve.GenAIPromptInfo
type GenAIProviderInfo = asymptoteobserve.GenAIProviderInfo
type GenAIRequestInfo = asymptoteobserve.GenAIRequestInfo
type GenAIResponseInfo = asymptoteobserve.GenAIResponseInfo
type GenAIRetrievalInfo = asymptoteobserve.GenAIRetrievalInfo
type GenAITokenInfo = asymptoteobserve.GenAITokenInfo
type GenAIToolInfo = asymptoteobserve.GenAIToolInfo
type GenAIToolCallInfo = asymptoteobserve.GenAIToolCallInfo
type GenAIUsageInfo = asymptoteobserve.GenAIUsageInfo
type GenAIUsageCacheCreationInfo = asymptoteobserve.GenAIUsageCacheCreationInfo
type GenAIUsageCacheReadInfo = asymptoteobserve.GenAIUsageCacheReadInfo
type GenAIUsageReasoningInfo = asymptoteobserve.GenAIUsageReasoningInfo
type GenAIWorkflowInfo = asymptoteobserve.GenAIWorkflowInfo
type Event = asymptoteobserve.Event
type NewEventOptions = asymptoteobserve.NewEventOptions
type Envelope = asymptoteobserve.Envelope

const (
	ContentRetentionMetadata     = asymptoteobserve.ContentRetentionMetadata
	ContentRetentionRedacted     = asymptoteobserve.ContentRetentionRedacted
	ContentRetentionDeidentified = asymptoteobserve.ContentRetentionDeidentified
	ContentRetentionFull         = asymptoteobserve.ContentRetentionFull

	SystemContextSkillListing       = asymptoteobserve.SystemContextSkillListing
	SystemContextInstructions       = asymptoteobserve.SystemContextInstructions
	SystemContextHookOutput         = asymptoteobserve.SystemContextHookOutput
	SystemContextAgentListing       = asymptoteobserve.SystemContextAgentListing
	SystemContextWorkspaceState     = asymptoteobserve.SystemContextWorkspaceState
	SystemContextMCPInstructions    = asymptoteobserve.SystemContextMCPInstructions
	SystemContextAttachedFile       = asymptoteobserve.SystemContextAttachedFile
	SystemContextSourceSystemPrompt = asymptoteobserve.SystemContextSourceSystemPrompt
	SystemContextSourceTranscript   = asymptoteobserve.SystemContextSourceTranscript
)

var NewEvent = asymptoteobserve.NewEvent
