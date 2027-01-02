package learning

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// CandidateScoreThreshold is the minimum evaluation score (the mean of the
// rubric probabilities) a completed evaluation needs to become a candidate.
const CandidateScoreThreshold = 0.60

// TaskSuccessQuestionID names the rubric question that asks whether the trace
// completed the user's task.
const TaskSuccessQuestionID = "task_success"

// CandidateTaskSuccessThreshold is a precondition that the score cannot stand in
// for. The score is a mean, so two high answers about reusability and evidence
// could outvote a judge who said the task failed: 0.27/0.86/0.69 averages 0.6067
// and cleared CandidateScoreThreshold (#649). A trace whose task_success
// probability is below this value is never promoted, whatever its score.
const CandidateTaskSuccessThreshold = 0.50

// PromotionDecision reports whether a completed evaluation should become a
// memory candidate, and when it should not, why. It applies the task_success
// precondition before the score threshold, so the stored Score keeps its meaning
// (the plain mean shown to reviewers) while a failed task can no longer be
// averaged into a candidate. An evaluation without a task_success answer fails
// the precondition, because nothing says the task succeeded.
func PromotionDecision(eval asymptoteobserve.LearningEvaluationV1) (bool, string) {
	if eval.Status != asymptoteobserve.LearningEvaluationStatusCompleted {
		return false, fmt.Sprintf("evaluation status is %s, not %s", eval.Status, asymptoteobserve.LearningEvaluationStatusCompleted)
	}
	taskSuccess, ok := questionProbability(eval, TaskSuccessQuestionID)
	if !ok {
		return false, TaskSuccessQuestionID + " was not answered"
	}
	if taskSuccess < CandidateTaskSuccessThreshold {
		return false, fmt.Sprintf("%s %s is below %.2f", TaskSuccessQuestionID, formatBelow(taskSuccess, CandidateTaskSuccessThreshold), CandidateTaskSuccessThreshold)
	}
	if eval.Score < CandidateScoreThreshold {
		return false, fmt.Sprintf("score %s is below %.2f", formatBelow(eval.Score, CandidateScoreThreshold), CandidateScoreThreshold)
	}
	return true, ""
}

// formatBelow renders value, known to be below limit, with the fewest decimals
// (at least two) that still read as below it, so a reason never says "0.50 is
// below 0.50" for 0.4999.
func formatBelow(value, limit float64) string {
	for precision := 2; precision <= 6; precision++ {
		text := strconv.FormatFloat(value, 'f', precision, 64)
		if parsed, err := strconv.ParseFloat(text, 64); err == nil && parsed < limit {
			return text
		}
	}
	return strconv.FormatFloat(value, 'g', -1, 64)
}

func questionProbability(eval asymptoteobserve.LearningEvaluationV1, id string) (float64, bool) {
	for _, question := range eval.Questions {
		if question.ID == id {
			return question.Probability, true
		}
	}
	return 0, false
}

func CandidateFromEvaluation(eval asymptoteobserve.LearningEvaluationV1) (asymptoteobserve.LearningCandidateV1, bool) {
	if ok, _ := PromotionDecision(eval); !ok {
		return asymptoteobserve.LearningCandidateV1{}, false
	}
	kind := candidateKind(eval)
	title := candidateTitle(eval, kind)
	body := candidateBody(eval)
	candidate := asymptoteobserve.LearningCandidateV1{
		SchemaVersion:      asymptoteobserve.LearningSchemaVersion,
		State:              asymptoteobserve.LearningCandidateStateCandidate,
		Kind:               kind,
		Title:              title,
		Body:               body,
		Applicability:      candidateApplicability(eval),
		Tags:               defaultTags(kind, eval.Trace.Harness.Name),
		Project:            eval.Project,
		SourceEvaluationID: eval.ID,
		Evidence: []asymptoteobserve.LearningEvidenceV1{
			{
				TraceID:  eval.Trace.ID,
				EventIDs: append([]string(nil), eval.Trace.EventIDs...),
				Summary:  strings.TrimSpace(eval.Trace.Title),
			},
		},
	}
	candidate.ID = CandidateID(candidate)
	return candidate, true
}

// ApprovalEdits carries reviewer-authored text that replaces the candidate's
// fields in the approved memory. The evaluator scores traces but does not write
// lessons, so a reviewer (or an agent the reviewer is working with) supplies the
// title, body, and applicability after reading the source trace. Empty fields
// keep the candidate's value. The candidate record itself is left as the
// evaluator produced it, so the review history shows what was changed.
type ApprovalEdits struct {
	Title         string
	Body          string
	Applicability string
	Kind          string
	Tags          []string
}

func ApproveCandidate(store *Store, id, reason string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	return ApproveCandidateWithEdits(store, id, reason, ApprovalEdits{})
}

func ApproveCandidateWithEdits(store *Store, id, reason string, edits ApprovalEdits) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	db, err := store.db()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	defer tx.Rollback()
	candidate, ok, err := getCandidate(tx, id)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate not found: %s", id)
	}
	now := nowString()
	memory, err := approvedMemory(candidate, edits, now)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	candidate.State = asymptoteobserve.LearningCandidateStateApproved
	candidate.MemoryID = memory.ID
	candidate.ApprovedAt = now
	candidate.ReviewReason = strings.TrimSpace(reason)
	if err := putMemory(tx, memory); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := putCandidate(tx, candidate); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	return candidate, memory, nil
}

// PreviewApproval returns the memory ApproveCandidateWithEdits would store for the same
// candidate and edits, without writing anything, so a person can read exactly what they are
// approving. It refuses what approval refuses.
func PreviewApproval(store *Store, id string, edits ApprovalEdits) (asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	candidate, ok, err := store.GetCandidate(id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate not found: %s", id)
	}
	return approvedMemory(candidate, edits, nowString())
}

// approvedMemory builds the memory a candidate becomes with a reviewer's edits. The reviewed
// fields must hold nothing a terminal hides (escape sequences, bidirectional overrides,
// zero-width and tag characters): a person approves the memory from how it is shown, and the
// same text later reaches every agent that recalls it or loads its skill. Evidence summaries are
// trace titles, not reviewed text, so their hidden characters are removed instead.
func approvedMemory(candidate asymptoteobserve.LearningCandidateV1, edits ApprovalEdits, now string) (asymptoteobserve.LearningMemoryV1, error) {
	if candidate.State != asymptoteobserve.LearningCandidateStateCandidate {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate %s is %s, not candidate", candidate.ID, candidate.State)
	}
	memory := asymptoteobserve.LearningMemoryV1{
		SchemaVersion:    asymptoteobserve.LearningSchemaVersion,
		CandidateID:      candidate.ID,
		Kind:             asymptoteobserve.FirstNonEmpty(strings.TrimSpace(edits.Kind), candidate.Kind),
		Title:            asymptoteobserve.FirstNonEmpty(edits.Title, candidate.Title),
		Body:             normalizeLineEndings(asymptoteobserve.FirstNonEmpty(edits.Body, candidate.Body)),
		Applicability:    asymptoteobserve.FirstNonEmpty(edits.Applicability, candidate.Applicability),
		Tags:             approvedTags(edits.Tags, candidate.Tags),
		Project:          candidate.Project,
		FailureSignature: candidate.FailureSignature,
		Evidence:         reviewedEvidence(candidate.Evidence),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := checkReviewedMemory(memory); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	memory.ID = MemoryID(memory)
	return memory, nil
}

// reviewedEvidence copies evidence with the hidden characters removed from each summary. A
// summary is a trace's title, which the session sets, so it is cleaned rather than refused; the
// approval prompt shows it with the rest of the memory.
func reviewedEvidence(evidence []asymptoteobserve.LearningEvidenceV1) []asymptoteobserve.LearningEvidenceV1 {
	out := append([]asymptoteobserve.LearningEvidenceV1(nil), evidence...)
	for i := range out {
		out[i].Summary = stripHiddenText(out[i].Summary)
	}
	return out
}

// approvedTags uses the reviewer's tags when any were given, trimmed and without
// empties or duplicates, and otherwise the candidate's.
func approvedTags(edited, original []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tag := range edited {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	if len(out) > 0 {
		return out
	}
	return append([]string(nil), original...)
}

func RejectCandidate(store *Store, id, reason string) (asymptoteobserve.LearningCandidateV1, error) {
	db, err := store.db()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	defer tx.Rollback()
	candidate, ok, err := getCandidate(tx, id)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("candidate not found: %s", id)
	}
	if candidate.State != asymptoteobserve.LearningCandidateStateCandidate {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("candidate %s is %s, not candidate", id, candidate.State)
	}
	candidate.State = asymptoteobserve.LearningCandidateStateRejected
	candidate.RejectedAt = nowString()
	candidate.ReviewReason = strings.TrimSpace(reason)
	if err := putCandidate(tx, candidate); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	return candidate, nil
}

func SupersedeCandidate(store *Store, id, replacementMemoryID, reason string) (asymptoteobserve.LearningCandidateV1, error) {
	if strings.TrimSpace(replacementMemoryID) == "" {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("replacement memory id is required")
	}
	db, err := store.db()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	defer tx.Rollback()
	replacement, ok, err := getMemory(tx, replacementMemoryID)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("replacement memory not found: %s", replacementMemoryID)
	}
	if replacement.RetiredAt != "" {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("replacement memory %s was retired", replacementMemoryID)
	}
	if replacement.SupersededBy != "" {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("replacement memory %s was superseded by %s", replacementMemoryID, replacement.SupersededBy)
	}
	candidate, ok, err := getCandidate(tx, id)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("candidate not found: %s", id)
	}
	if candidate.Project.ID != replacement.Project.ID {
		return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("replacement memory belongs to a different project")
	}
	// An approved candidate's memory may have been edited or updated since: its MemoryID names the
	// version it was approved as, and the lesson now in use is the latest version of that lineage.
	// Supersede that one, so the lesson leaves list, search and MCP and the earlier versions keep
	// their links, and refuse a replacement from the same lineage, which is the lesson itself.
	var current asymptoteobserve.LearningMemoryV1
	hasMemory := false
	if candidate.MemoryID != "" {
		memory, ok, err := getMemory(tx, candidate.MemoryID)
		if err != nil {
			return asymptoteobserve.LearningCandidateV1{}, err
		}
		if ok {
			latest, found, err := latestInLineage(func(id string) (asymptoteobserve.LearningMemoryV1, bool, error) { return getMemory(tx, id) }, memory)
			if err != nil {
				return asymptoteobserve.LearningCandidateV1{}, err
			}
			if !found {
				latest = memory
			}
			// A retired lesson is already out of use: superseding it would replace the retirement and
			// its reason with a replacement link.
			if latest.RetiredAt != "" {
				if latest.RetiredReason != "" {
					return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("memory %s was retired: %s; it cannot be superseded", latest.ID, latest.RetiredReason)
				}
				return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("memory %s was retired; it cannot be superseded", latest.ID)
			}
			current, hasMemory = latest, true
			lineageID, _ := asymptoteobserve.LearningMemoryLineage(memory)
			if replacementLineage, _ := asymptoteobserve.LearningMemoryLineage(replacement); replacementLineage == lineageID {
				return asymptoteobserve.LearningCandidateV1{}, fmt.Errorf("a memory cannot supersede itself: %s is a version of %s", replacement.ID, lineageID)
			}
		}
	}
	now := nowString()
	candidate.State = asymptoteobserve.LearningCandidateStateSuperseded
	candidate.SupersededAt = now
	candidate.SupersededBy = replacement.ID
	candidate.ReviewReason = strings.TrimSpace(reason)
	if err := putCandidate(tx, candidate); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	if hasMemory {
		current.SupersededBy = replacement.ID
		current.UpdatedAt = now
		if err := putMemory(tx, current); err != nil {
			return asymptoteobserve.LearningCandidateV1{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, err
	}
	return candidate, nil
}

// RetireMemory marks an approved memory retired, so it is excluded from list, search and MCP like a
// superseded memory but without naming a replacement, for a memory that is simply wrong or obsolete.
// The record is kept for history and beacon memory show reports it as retired. Retiring a memory
// that is already retired keeps its original retirement time and records the new reason.
func RetireMemory(store *Store, id, reason string) (asymptoteobserve.LearningMemoryV1, error) {
	db, err := store.db()
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	defer tx.Rollback()
	memory, ok, err := getMemory(tx, id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory not found: %s", id)
	}
	// An earlier version of an edited memory is not the lesson in use: retiring it would leave the
	// latest version active. Refuse it and name the latest, as an edit does.
	latest, found, err := latestInLineage(func(id string) (asymptoteobserve.LearningMemoryV1, bool, error) { return getMemory(tx, id) }, memory)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if found && latest.ID != memory.ID {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s was superseded by version %d, %s: retire the latest version instead", memory.ID, latest.Version, latest.ID)
	}
	now := nowString()
	if memory.RetiredAt == "" {
		memory.RetiredAt = now
	}
	// A repeat retire without a reason keeps the one already recorded.
	if reason = strings.TrimSpace(reason); reason != "" {
		memory.RetiredReason = reason
	}
	memory.UpdatedAt = now
	if err := putMemory(tx, memory); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	return memory, nil
}

// EditMemory writes the next version of an approved memory: a copy of the latest version with
// edits applied (empty fields keep the current value, and tags replace the current tags when any
// are given), the same lineage and candidate, and the version number after it. The edited version
// is marked superseded by the new one, so list, search, MCP and skills see only the latest, and
// every earlier version is kept for beacon memory show --history. Only the latest version of a
// memory that is not retired can be edited, and an edit that changes nothing is refused.
func EditMemory(store *Store, id, reason string, edits ApprovalEdits) (asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	db, err := store.db()
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	defer tx.Rollback()
	current, ok, err := getMemory(tx, id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory not found: %s", id)
	}
	next, err := editedMemory(current, reason, edits, nowString())
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	current.LineageID, current.Version = asymptoteobserve.LearningMemoryLineage(current)
	current.SupersededBy = next.ID
	if err := putMemory(tx, current); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := putMemory(tx, next); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	return next, nil
}

// PreviewEdit returns the version EditMemory would write for the same memory and edits, without
// writing anything, so a person can read exactly what they are approving. It refuses what
// EditMemory refuses.
func PreviewEdit(store *Store, id string, edits ApprovalEdits) (asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	current, ok, err := store.GetMemory(id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory not found: %s", id)
	}
	return editedMemory(current, "", edits, nowString())
}

// editedMemory builds the next version of current with a reviewer's edits. Like an approval, its
// text must hold nothing a terminal hides: an edit is how a memory's text changes after approval.
func editedMemory(current asymptoteobserve.LearningMemoryV1, reason string, edits ApprovalEdits, now string) (asymptoteobserve.LearningMemoryV1, error) {
	if current.SupersededBy != "" {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s was superseded by %s: edit the latest version instead", current.ID, current.SupersededBy)
	}
	if current.RetiredAt != "" {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s was retired and cannot be edited", current.ID)
	}
	lineageID, version := asymptoteobserve.LearningMemoryLineage(current)
	next := current
	next.Kind = asymptoteobserve.FirstNonEmpty(strings.TrimSpace(edits.Kind), current.Kind)
	next.Title = asymptoteobserve.FirstNonEmpty(strings.TrimSpace(edits.Title), current.Title)
	next.Body = normalizeLineEndings(asymptoteobserve.FirstNonEmpty(edits.Body, current.Body))
	next.Applicability = asymptoteobserve.FirstNonEmpty(edits.Applicability, current.Applicability)
	next.Tags = approvedTags(edits.Tags, current.Tags)
	next.Evidence = reviewedEvidence(current.Evidence)
	if !memoryContentChanged(current, next) {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("the edit does not change memory %s", current.ID)
	}
	if err := checkReviewedMemory(next); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	next.LineageID = lineageID
	next.Version = version + 1
	next.PreviousVersionID = current.ID
	next.EditReason = strings.TrimSpace(reason)
	next.ID = MemoryVersionID(lineageID, next.Version)
	next.SupersededBy = ""
	next.CreatedAt = now
	next.UpdatedAt = now
	return next, nil
}

// memoryContentChanged reports whether b differs from a in anything a reader of the memory sees.
func memoryContentChanged(a, b asymptoteobserve.LearningMemoryV1) bool {
	if a.Kind != b.Kind || a.Title != b.Title || a.Body != b.Body || a.Applicability != b.Applicability {
		return true
	}
	if len(a.Tags) != len(b.Tags) {
		return true
	}
	for i := range a.Tags {
		if a.Tags[i] != b.Tags[i] {
			return true
		}
	}
	return false
}

func candidateKind(eval asymptoteobserve.LearningEvaluationV1) string {
	title := strings.ToLower(eval.Trace.Title)
	switch {
	case strings.Contains(title, "convention") || strings.Contains(title, "standard"):
		return asymptoteobserve.LearningMemoryKindConvention
	case strings.Contains(title, "gotcha") || strings.Contains(title, "pitfall"):
		return asymptoteobserve.LearningMemoryKindGotcha
	case strings.Contains(title, "workflow") || strings.Contains(title, "process"):
		return asymptoteobserve.LearningMemoryKindWorkflow
	case strings.Contains(title, "fix") || strings.Contains(title, "debug") || strings.Contains(title, "fail"):
		return asymptoteobserve.LearningMemoryKindDebuggingPattern
	default:
		return asymptoteobserve.LearningMemoryKindCorrection
	}
}

func candidateTitle(eval asymptoteobserve.LearningEvaluationV1, kind string) string {
	title := strings.TrimSpace(eval.Trace.Title)
	if title == "" {
		title = eval.Trace.ID
	}
	return strings.TrimSpace(strings.ReplaceAll(kind, "_", " ")) + ": " + title
}

// candidateBody uses per-question rationale only when a compatible evaluator
// supplied it through the legacy questions/results response shapes. TypeSafe Noul
// answers contain probabilities, not rationale, so the normal Jev path explicitly
// says that no lesson text was extracted instead of presenting scores as guidance.
func candidateBody(eval asymptoteobserve.LearningEvaluationV1) string {
	var rationale []string
	for _, question := range eval.Questions {
		if reason := QuestionReason(question); reason != "" {
			rationale = append(rationale, fmt.Sprintf("- %s: %s", question.ID, reason))
		}
	}
	var lines []string
	if len(rationale) > 0 {
		lines = append(lines, "Reusable lesson extracted from a reviewed Beacon trace.")
		lines = append(lines, "")
		lines = append(lines, "Evaluator rationale:")
		lines = append(lines, rationale...)
	} else {
		lines = append(lines, "Beacon trace flagged for review by evaluation scores.")
		lines = append(lines, "")
		lines = append(lines, "The evaluator returned scores with no rationale, so no lesson text was extracted. Review the source trace before approving.")
	}
	lines = append(lines, "")
	lines = append(lines, "Trace: "+eval.Trace.ID)
	if eval.Trace.Harness.Name != "" {
		lines = append(lines, "Harness: "+eval.Trace.Harness.Name)
	}
	if eval.Trace.Title != "" {
		lines = append(lines, "Observed workflow: "+eval.Trace.Title)
	}
	lines = append(lines, "")
	lines = append(lines, "Evaluation signals:")
	for _, question := range eval.Questions {
		lines = append(lines, fmt.Sprintf("- %s: %.2f", question.ID, question.Probability))
	}
	return strings.Join(lines, "\n")
}

// What Beacon fills in when nobody gave an applicability or tags. Search leaves out the sentences
// and the beacon tag, which nearly every record carries (searchText).
const (
	defaultTaskApplicability     = "When a future agent works on a similar task in this project."
	defaultWorkflowApplicability = "When a future agent in this project hits a similar workflow, regardless of harness."
	beaconTag                    = "beacon"
)

func candidateApplicability(eval asymptoteobserve.LearningEvaluationV1) string {
	if eval.Trace.Harness.Name == "" {
		return defaultTaskApplicability
	}
	return defaultWorkflowApplicability
}

// defaultTags are the tags a record gets when nobody gave any: beacon, the kind and, when known,
// the harness the lesson came from.
func defaultTags(kind, harness string) []string {
	tags := []string{beaconTag, kind}
	if harness != "" {
		tags = append(tags, harness)
	}
	return tags
}
