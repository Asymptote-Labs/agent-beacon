package learning

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// evaluateUnusableReply runs Evaluate against a stub that answers with body and requires a failed
// evaluation that carries no score, no answer from the reply and no candidate.
func evaluateUnusableReply(t *testing.T, body string) (asymptoteobserve.LearningEvaluationV1, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	eval, err := Evaluate(t.Context(), EvaluatorOptions{Endpoint: server.URL}, EvaluationInput{
		Project: asymptoteobserve.LearningProjectV1{ID: "project-1"},
		Trace:   testTraceShow(),
	})
	if err == nil {
		_, promoted := CandidateFromEvaluation(eval)
		t.Fatalf("Evaluate accepted the reply: status %s, score %.4f, promoted %v", eval.Status, eval.Score, promoted)
	}
	if eval.Status != asymptoteobserve.LearningEvaluationStatusFailed || eval.Error != err.Error() || eval.ID == "" {
		t.Fatalf("evaluation = status %q, error %q, id %q; want a storable failure with error %q", eval.Status, eval.Error, eval.ID, err)
	}
	if eval.Score != 0 {
		t.Fatalf("failed evaluation has score %v", eval.Score)
	}
	for _, question := range eval.Questions {
		if question.Probability != 0 {
			t.Fatalf("failed evaluation kept an answer from the reply: %#v", question)
		}
	}
	if _, ok := CandidateFromEvaluation(eval); ok {
		t.Fatal("failed evaluation was promoted")
	}
	return eval, err
}

// A reply that does not judge every rubric question has no score. Counting a missing
// answer as 0 and clamping an out-of-range one made nearly every body below a completed evaluation.
func TestEvaluateFailsWhenAReplyDoesNotAnswerTheRubric(t *testing.T) {
	const unanswered = "Jev response did not answer reusable_correction"
	for _, tc := range []struct{ name, body, want string }{
		// (0.9 + 0.95 + 0) / 3 = 0.6167, over the 0.60 threshold.
		{"question missing", `{"answers":{"task_success":{"noul":0.9},"evidence_supported":{"noul":0.95}}}`, unanswered},
		{"question missing from the list shape", `{"questions":[{"id":"task_success","probability":0.9},{"id":"evidence_supported","probability":0.95}]}`, unanswered},
		{"question missing from results", `{"results":[{"id":"task_success","probability":0.9},{"id":"evidence_supported","probability":0.95}]}`, unanswered},
		{"answer without a value", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"type":"noul"},"evidence_supported":{"noul":0.95}}}`, unanswered},
		{"null value", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":null},"evidence_supported":{"noul":0.95}}}`, unanswered},
		{"only a choice", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"choice":"true"},"evidence_supported":{"noul":0.95}}}`, unanswered},
		{"list entry without a probability", `{"questions":[{"id":"task_success","probability":0.9},{"id":"reusable_correction"},{"id":"evidence_supported","probability":0.95}]}`, unanswered},
		{"misnamed question", `{"answers":{"task_success":{"noul":0.9},"reusable_corrections":{"noul":0.9},"evidence_supported":{"noul":0.95}}}`, unanswered},
		{"no rubric question answered", `{"answers":{"other":{"noul":0.9}}}`, "Jev response did not answer task_success"},
		{"overall score cannot stand in for an answer", `{"score":0.9,"answers":{"task_success":{"noul":0.9},"evidence_supported":{"noul":0.95}}}`, unanswered},
		// Clamped, 90 was a perfect 1: (1 + 0.5 + 0.5) / 3 = 0.6667.
		{"percent", `{"answers":{"task_success":{"noul":90},"reusable_correction":{"noul":0.5},"evidence_supported":{"noul":0.5}}}`, "Jev response answered task_success with 90, not a probability from 0 to 1"},
		{"all percents", `{"answers":{"task_success":{"noul":90},"reusable_correction":{"noul":80},"evidence_supported":{"noul":70}}}`, "answered task_success with 90,"},
		{"just over 1", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":1.0001}}}`, "answered evidence_supported with 1.0001,"},
		{"negative", `{"questions":[{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":-0.1},{"id":"evidence_supported","probability":0.95}]}`, "answered reusable_correction with -0.1,"},
		{"answered twice", `{"questions":[{"id":"task_success","probability":0.1},{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":0.9},{"id":"evidence_supported","probability":0.9}]}`, "Jev response answered task_success more than once"},
		// The mean is (0.9 + 0.1 + 0.1) / 3 = 0.3667; the overall score replaces it.
		{"overall score out of range", `{"score":90,"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.1},"evidence_supported":{"noul":0.1}}}`, "Jev response gave an overall score of 90, not a number from 0 to 1"},
		{"negative overall score", `{"score":-1,"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":0.9}}}`, "overall score of -1,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := evaluateUnusableReply(t, tc.body); !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// The controls for the test above: a complete, in-range reply keeps the score it always had.
func TestEvaluateScoresACompleteReplyAsBefore(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantScore string
		wantPromoted          bool
	}{
		// (0.9 + 0.8 + 0.7) / 3
		{"answers", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.8},"evidence_supported":{"noul":0.7}}}`, "0.8000", true},
		{"list shape in another order", `{"results":[{"id":"evidence_supported","probability":0.7},{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":0.8}]}`, "0.8000", true},
		{"probability and score fields", `{"answers":{"task_success":{"probability":0.9},"reusable_correction":{"score":0.8},"evidence_supported":{"noul":0.7}}}`, "0.8000", true},
		// An answer of 0 is an answer: (0.9 + 0 + 0.95) / 3, the same number the skipped question gave.
		{"explicit 0", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0},"evidence_supported":{"noul":0.95}}}`, "0.6167", true},
		{"explicit 0 in the list shape", `{"questions":[{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":0},{"id":"evidence_supported","probability":0.95}]}`, "0.6167", true},
		// (1 + 0 + 1) / 3
		{"both ends of the range", `{"answers":{"task_success":{"noul":1},"reusable_correction":{"noul":0},"evidence_supported":{"noul":1}}}`, "0.6667", true},
		{"question outside the rubric", `{"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.8},"evidence_supported":{"noul":0.7},"other":{"noul":90}}}`, "0.8000", true},
		{"overall score 0", `{"score":0,"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.8},"evidence_supported":{"noul":0.7}}}`, "0.0000", false},
		{"overall score 1", `{"score":1,"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.1},"evidence_supported":{"noul":0.1}}}`, "1.0000", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eval := evaluateWithJevBody(t, tc.body)
			if got := fmt.Sprintf("%.4f", eval.Score); eval.Status != asymptoteobserve.LearningEvaluationStatusCompleted || got != tc.wantScore {
				t.Fatalf("evaluation = %s with score %s, want completed with %s", eval.Status, got, tc.wantScore)
			}
			if len(eval.Questions) != len(RubricQuestions) {
				t.Fatalf("questions = %#v", eval.Questions)
			}
			for i, question := range eval.Questions {
				if question.ID != RubricQuestions[i].ID || question.Prompt != RubricQuestions[i].Prompt {
					t.Fatalf("question %d = %#v, want %s", i, question, RubricQuestions[i].ID)
				}
			}
			if _, promoted := CandidateFromEvaluation(eval); promoted != tc.wantPromoted {
				t.Fatalf("promoted = %v, want %v", promoted, tc.wantPromoted)
			}
		})
	}
}

// The usage and model of a reply that cannot be scored are kept, because it was still paid for.
func TestEvaluateKeepsUsageOfAnUnusableReply(t *testing.T) {
	eval, _ := evaluateUnusableReply(t, `{"model":"jev-resolved","usage":{"input_tokens":100,"cost_usd":0.0002},"answers":{"task_success":{"noul":0.9}}}`)
	if eval.EvaluatorModel != "jev-resolved" || eval.Usage == nil || eval.Usage.InputTokens != 100 || eval.CostEstimateUSD != 0.0002 {
		t.Fatalf("model %q, usage %#v, cost %v", eval.EvaluatorModel, eval.Usage, eval.CostEstimateUSD)
	}
}

// JSON cannot carry NaN or an infinity, so a reply that tries fails while it is decoded. The range
// check refuses them as well, for any other way one could arrive.
func TestEvaluateRejectsNonFiniteValues(t *testing.T) {
	for _, body := range []string{
		`{"answers":{"task_success":{"noul":NaN},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":0.9}}}`,
		`{"answers":{"task_success":{"noul":1e999},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":0.9}}}`,
		`{"answers":{"task_success":{"noul":"0.9"},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":0.9}}}`,
		`{"score":1e999,"answers":{"task_success":{"noul":0.9},"reusable_correction":{"noul":0.9},"evidence_supported":{"noul":0.9}}}`,
	} {
		evaluateUnusableReply(t, body)
	}
	for _, value := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if isProbability(value) {
			t.Errorf("isProbability(%v) = true", value)
		}
		results := questionsFromJevAnswers(map[string]jevAnswer{
			"task_success": {Noul: &value}, "reusable_correction": {Noul: &value}, "evidence_supported": {Noul: &value},
		})
		if _, err := rubricAnswers(results); err == nil || !strings.Contains(err.Error(), "answered task_success with") {
			t.Errorf("rubricAnswers(%v) error = %v, want one naming task_success", value, err)
		}
	}
}
