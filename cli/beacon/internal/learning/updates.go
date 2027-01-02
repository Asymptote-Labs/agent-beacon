package learning

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Thresholds for reading a candidate as an update of an approved memory. Similarity is the
// Jaccard index of the two texts' words (see similarityWords). A title is short, so it needs more
// of its words in common than a body does to say the same thing.
const (
	likelyUpdateTitleSimilarity = 0.6
	likelyUpdateBodySimilarity  = 0.5
	// maxLikelyUpdates bounds the matches reported for one candidate, best first.
	maxLikelyUpdates = 3
)

// Reasons a candidate is read as a likely update of a memory.
const (
	LikelyUpdateReasonSimilarTitle = "similar_title"
	LikelyUpdateReasonSimilarBody  = "similar_body"
)

// LikelyUpdate names an approved memory a candidate looks like an update of, and why. Approving
// the candidate with --updates MemoryID writes it as that memory's next version instead of as a
// separate memory.
type LikelyUpdate struct {
	MemoryID        string   `json:"memory_id"`
	Title           string   `json:"title"`
	Version         int      `json:"version"`
	Reasons         []string `json:"reasons"`
	TitleSimilarity float64  `json:"title_similarity"`
	BodySimilarity  float64  `json:"body_similarity"`
}

// FlaggedCandidate is a candidate with the approved memories it looks like an update of. The
// flags are derived when the candidate is read and never stored, so they follow the memories as
// they are edited, retired or superseded.
type FlaggedCandidate struct {
	asymptoteobserve.LearningCandidateV1
	LikelyUpdates []LikelyUpdate `json:"likely_updates,omitempty"`
}

// FlagLikelyUpdates compares each candidate still awaiting review with the latest version of
// every approved memory in its project, and names the memories it looks like an update of:
// a title or body that shares most of its words with the memory's. Candidates already reviewed
// are returned unflagged. It only reads, and a missing store flags nothing.
func FlagLikelyUpdates(store *Store, candidates []asymptoteobserve.LearningCandidateV1) ([]FlaggedCandidate, error) {
	out := make([]FlaggedCandidate, 0, len(candidates))
	memoriesByProject := map[string][]asymptoteobserve.LearningMemoryV1{}
	for _, candidate := range candidates {
		flagged := FlaggedCandidate{LearningCandidateV1: candidate}
		if candidate.State == asymptoteobserve.LearningCandidateStateCandidate {
			memories, ok := memoriesByProject[candidate.Project.ID]
			if !ok {
				var err error
				memories, err = store.activeMemories(candidate.Project.ID)
				if err != nil {
					return nil, err
				}
				memoriesByProject[candidate.Project.ID] = memories
			}
			flagged.LikelyUpdates = likelyUpdates(candidate, memories)
		}
		out = append(out, flagged)
	}
	return out, nil
}

func likelyUpdates(candidate asymptoteobserve.LearningCandidateV1, memories []asymptoteobserve.LearningMemoryV1) []LikelyUpdate {
	candidateTitle, candidateBody := similarityWords(candidate.Title), similarityWords(candidate.Body)
	var out []LikelyUpdate
	for _, memory := range memories {
		titleSimilarity := jaccard(candidateTitle, similarityWords(memory.Title))
		bodySimilarity := jaccard(candidateBody, similarityWords(memory.Body))
		var reasons []string
		if titleSimilarity >= likelyUpdateTitleSimilarity {
			reasons = append(reasons, LikelyUpdateReasonSimilarTitle)
		}
		if bodySimilarity >= likelyUpdateBodySimilarity {
			reasons = append(reasons, LikelyUpdateReasonSimilarBody)
		}
		if len(reasons) == 0 {
			continue
		}
		_, version := asymptoteobserve.LearningMemoryLineage(memory)
		out = append(out, LikelyUpdate{
			MemoryID:        memory.ID,
			Title:           memory.Title,
			Version:         version,
			Reasons:         reasons,
			TitleSimilarity: roundSimilarity(titleSimilarity),
			BodySimilarity:  roundSimilarity(bodySimilarity),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].TitleSimilarity+out[i].BodySimilarity, out[j].TitleSimilarity+out[j].BodySimilarity
		if a != b {
			return a > b
		}
		return out[i].MemoryID < out[j].MemoryID
	})
	if len(out) > maxLikelyUpdates {
		out = out[:maxLikelyUpdates]
	}
	return out
}

// similarityStopWords are words too common in lessons to say whether two say the same thing.
var similarityStopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true, "when": true,
	"then": true, "from": true, "into": true, "before": true, "after": true, "are": true, "was": true,
	"not": true, "but": true, "you": true, "its": true, "use": true, "run": true,
}

// similarityWords is the set of words of text that two lessons saying the same thing share:
// lower-cased runs of letters and digits, at least three long, without common words.
func similarityWords(text string) map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if len([]rune(word)) < 3 || similarityStopWords[word] {
			continue
		}
		words[word] = true
	}
	return words
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	shared := 0
	for word := range a {
		if b[word] {
			shared++
		}
	}
	return float64(shared) / float64(len(a)+len(b)-shared)
}

func roundSimilarity(value float64) float64 {
	return float64(int(value*100+0.5)) / 100
}

// activeMemories returns every approved memory of a project that is neither superseded nor
// retired, unpaged: the latest version of each memory in effect.
func (s *Store) activeMemories(projectID string) ([]asymptoteobserve.LearningMemoryV1, error) {
	out := []asymptoteobserve.LearningMemoryV1{}
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return out, err
	}
	defer db.Close()
	// Like ListMemories, read retirement from canonical JSON so schema-1 stores
	// without the retired_at column do not need a write migration.
	rows, err := db.Query(`SELECT memory_json FROM memories WHERE project_id = ?
		AND (superseded_by IS NULL OR superseded_by = '') AND coalesce(json_extract(memory_json, '$.retired_at'), '') = ''
		ORDER BY updated_at DESC, id ASC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var memory asymptoteobserve.LearningMemoryV1
		if err := json.Unmarshal([]byte(raw), &memory); err != nil {
			return nil, err
		}
		out = append(out, memory)
	}
	return out, rows.Err()
}

// ApproveCandidateAsUpdate approves a candidate as the next version of an approved memory instead
// of as a separate memory: the new version takes the candidate's text (with the reviewer's edits),
// keeps the memory's lineage, takes the next version number, and records the candidate it came
// from; its evidence is the memory's followed by the candidate's. The version it replaces is marked
// superseded by it, as an edit is. The memory must be the latest version of a memory in the
// candidate's project that is not retired.
func ApproveCandidateAsUpdate(store *Store, id, memoryID, reason string, edits ApprovalEdits) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	if strings.TrimSpace(memoryID) == "" {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("the memory to update is required")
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
	current, ok, err := getMemory(tx, memoryID)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory not found: %s", memoryID)
	}
	now := nowString()
	next, err := updatedMemory(candidate, current, reason, edits, now)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	current.LineageID, current.Version = asymptoteobserve.LearningMemoryLineage(current)
	current.SupersededBy = next.ID
	candidate.State = asymptoteobserve.LearningCandidateStateApproved
	candidate.MemoryID = next.ID
	candidate.ApprovedAt = now
	candidate.ReviewReason = strings.TrimSpace(reason)
	if err := putMemory(tx, current); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := putMemory(tx, next); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := putCandidate(tx, candidate); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	return candidate, next, nil
}

// PreviewUpdate returns the version ApproveCandidateAsUpdate would write for the same candidate,
// memory and edits, without writing anything, so a person can read exactly what they are
// approving. It refuses what ApproveCandidateAsUpdate refuses.
func PreviewUpdate(store *Store, id, memoryID string, edits ApprovalEdits) (asymptoteobserve.LearningMemoryV1, error) {
	kind := strings.TrimSpace(edits.Kind)
	if kind != "" && !ValidMemoryKind(kind) {
		return asymptoteobserve.LearningMemoryV1{}, unknownMemoryKind(kind)
	}
	if strings.TrimSpace(memoryID) == "" {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("the memory to update is required")
	}
	candidate, ok, err := store.GetCandidate(id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate not found: %s", id)
	}
	current, ok, err := store.GetMemory(memoryID)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory not found: %s", memoryID)
	}
	return updatedMemory(candidate, current, "", edits, nowString())
}

// updatedMemory builds the version a candidate becomes when it is approved as the next version of
// current. Its reviewed text is checked as an approval's is.
func updatedMemory(candidate asymptoteobserve.LearningCandidateV1, current asymptoteobserve.LearningMemoryV1, reason string, edits ApprovalEdits, now string) (asymptoteobserve.LearningMemoryV1, error) {
	if candidate.State != asymptoteobserve.LearningCandidateStateCandidate {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate %s is %s, not candidate", candidate.ID, candidate.State)
	}
	if current.SupersededBy != "" {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s was superseded by %s: update the latest version instead", current.ID, current.SupersededBy)
	}
	if current.RetiredAt != "" {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s was retired and cannot be updated", current.ID)
	}
	if current.Project.ID != candidate.Project.ID {
		return asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("memory %s belongs to a different project", current.ID)
	}
	lineageID, version := asymptoteobserve.LearningMemoryLineage(current)
	next := asymptoteobserve.LearningMemoryV1{
		SchemaVersion:     asymptoteobserve.LearningSchemaVersion,
		CandidateID:       candidate.ID,
		Kind:              asymptoteobserve.FirstNonEmpty(strings.TrimSpace(edits.Kind), candidate.Kind),
		Title:             asymptoteobserve.FirstNonEmpty(edits.Title, candidate.Title),
		Body:              normalizeLineEndings(asymptoteobserve.FirstNonEmpty(edits.Body, candidate.Body)),
		Applicability:     asymptoteobserve.FirstNonEmpty(edits.Applicability, candidate.Applicability),
		Tags:              approvedTags(edits.Tags, candidate.Tags),
		Project:           current.Project,
		FailureSignature:  asymptoteobserve.FirstNonEmpty(candidate.FailureSignature, current.FailureSignature),
		Evidence:          reviewedEvidence(mergeEvidence(current.Evidence, candidate.Evidence)),
		CreatedAt:         now,
		UpdatedAt:         now,
		LineageID:         lineageID,
		Version:           version + 1,
		PreviousVersionID: current.ID,
		EditReason:        strings.TrimSpace(reason),
	}
	if err := checkReviewedMemory(next); err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	next.ID = MemoryVersionID(lineageID, next.Version)
	return next, nil
}

// mergeEvidence is a's evidence followed by b's, leaving out an item of b whose trace a already
// cites.
func mergeEvidence(a, b []asymptoteobserve.LearningEvidenceV1) []asymptoteobserve.LearningEvidenceV1 {
	out := append([]asymptoteobserve.LearningEvidenceV1(nil), a...)
	seen := map[string]bool{}
	for _, item := range a {
		seen[item.TraceID] = true
	}
	for _, item := range b {
		if item.TraceID != "" && seen[item.TraceID] {
			continue
		}
		seen[item.TraceID] = true
		out = append(out, item)
	}
	return out
}
