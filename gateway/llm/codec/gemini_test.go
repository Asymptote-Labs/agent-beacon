package codec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

func TestGeminiProtoFieldNamesAndSingleObjects(t *testing.T) {
	body := `{
  "model":"models/stale",
  "system_instruction":{"parts":{"text":"sys"}},
  "contents":{"role":"user","parts":{"inline_data":{"mime_type":"image/png","data":"AAA"},"videoMetadata":{"fps":1}}},
  "tools":[{"function_declarations":[{"name":"inspect","parameters_json_schema":{"type":"object"}}]}],
  "tool_config":{"function_calling_config":{"mode":"AUTO"}},
  "generation_config":{"response_schema":{"type":"object"},"response_mime_type":"application/json"}
}`
	req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if req.Model != "" || len(req.Messages) != 2 || req.Messages[0].Parts[0].Text != "sys" {
		t.Fatalf("request = %+v", req)
	}
	media := req.Messages[1].Parts[0].Media
	if media == nil || media.MIME != "image/png" || media.Data != "AAA" {
		t.Fatalf("media = %+v", media)
	}
	if len(req.Tools) != 1 || string(req.Tools[0].Parameters) != `{"type":"object"}` {
		t.Fatalf("tools = %+v", req.Tools)
	}
	if !reflect.DeepEqual(req.Unknown, []string{"parts.videoMetadata"}) {
		t.Fatalf("unknown = %v", req.Unknown)
	}
	if len(req.Format) != 3 {
		t.Fatalf("format = %v", req.Format)
	}
	unknownOnly, err := DecodeRequest(llm.GeminiGenerateContent, []byte(`{"contents":{"parts":[{"executableCode":{"language":"PYTHON","code":"pass"}},{"codeExecutionResult":{"outcome":"OK"}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(unknownOnly.Messages) != 1 || len(unknownOnly.Messages[0].Parts) != 0 || !reflect.DeepEqual(unknownOnly.Unknown, []string{"parts.executableCode", "parts.codeExecutionResult"}) {
		t.Fatalf("unknown-only parts = %+v", unknownOnly)
	}
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, []byte(`{"contents":[{"parts":[{"executableCode":{}},{"codeExecutionResult":{}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(skimmed.Unknown, unknownOnly.Unknown) {
		t.Fatalf("skim unknown = %v, full unknown = %v", skimmed.Unknown, unknownOnly.Unknown)
	}
}

func TestGeminiProtoResponseFieldsAndBlockedPrompt(t *testing.T) {
	body := `{"response_id":"r","model_version":"m","candidates":[{"content":{"parts":{"function_call":{"name":"f","args":{}},"thought_signature":"sig"}},"finish_reason":"STOP"}],"usage_metadata":{"prompt_token_count":2,"candidates_token_count":3,"cached_content_token_count":1,"thoughts_token_count":4,"tool_use_prompt_token_count":5,"total_token_count":9}}`
	resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != "r" || resp.Model != "m" || resp.StopReason != "STOP" || resp.Usage != (llm.Usage{InputTokens: 7, OutputTokens: 7, CacheRead: 1, CacheReported: true}) {
		t.Fatalf("response = %+v", resp)
	}
	blocked, err := DecodeResponse(llm.GeminiGenerateContent, []byte(`{"prompt_feedback":{"block_reason":"SAFETY"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if blocked.StopReason != "SAFETY" || len(blocked.Parts) != 0 {
		t.Fatalf("blocked response = %+v", blocked)
	}
}

func TestGeminiThoughtSignatureSeparatesTurns(t *testing.T) {
	decode := func(signature string) string {
		t.Helper()
		body := `{"contents":{"role":"model","parts":{"function_call":{"name":"read","args":{"path":"a.go"}},"thought_signature":"` + signature + `"}}}`
		req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return req.Messages[0].Parts[0].Call.ID
	}
	if first, second := decode("turn-1"), decode("turn-2"); first == second {
		t.Fatalf("different turn signatures produced the same ID %q", first)
	}
}

func TestGeminiTurnIndexSeparatesIdenticalCalls(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]},` +
		`{"role":"user","parts":[{"text":"again"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]}` +
		`]}`)
	req, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := geminiMessageIDs(req.Messages)
	if len(calls) != 2 || calls[0] == calls[1] {
		t.Fatalf("identical calls in different turns = %v, want distinct IDs", calls)
	}
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Expand(llm.GeminiGenerateContent, skimmed, 0); err != nil {
		t.Fatal(err)
	}
	skimCalls, _ := geminiMessageIDs(skimmed.Messages)
	if !reflect.DeepEqual(skimCalls, calls) {
		t.Fatalf("skim calls %v, full calls %v", skimCalls, calls)
	}
}

func TestGeminiStreamCallIDsMatchResentTurn(t *testing.T) {
	single, err := DecodeResponse(llm.GeminiGenerateContent, []byte(`{"candidates":[{"content":{"parts":[{"function_call":{"name":"read","args":{"path":"a.go"}}}]}}]}`))
	if err != nil || len(single.Parts) != 1 {
		t.Fatalf("single snake_case call = %+v, %v", single, err)
	}
	stream := "data: {\"candidates\":[{\"content\":{\"parts\":[{\"function_call\":{\"name\":\"read\",\"args\":{\"path\":\"a.go\"}},\"thought_signature\":\"turn\"}]}}]}\n\n" +
		"data: {\"candidates\":[{\"content\":{\"parts\":[{\"function_call\":{\"name\":\"read\",\"args\":{\"path\":\"a.go\"}}}]}}]}\n\n"
	if events := collectSSE([]byte(stream)); len(events) != 2 {
		t.Fatalf("SSE events = %q", events)
	}
	reply, err := DecodeResponseWithRequest(llm.GeminiGenerateContent, []byte(stream), []byte(`{"contents":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	request := `{"contents":{"role":"model","parts":[` +
		`{"function_call":{"name":"read","args":{"path":"a.go"}},"thought_signature":"turn"},` +
		`{"function_call":{"name":"read","args":{"path":"a.go"}}}]}}`
	history, err := DecodeRequest(llm.GeminiGenerateContent, []byte(request))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := geminiMessageIDs(history.Messages)
	if len(reply.Parts) != 2 {
		t.Fatalf("stream parts = %+v, want two calls", reply.Parts)
	}
	got := []string{reply.Parts[0].Call.ID, reply.Parts[1].Call.ID}
	if !reflect.DeepEqual(got, want) || got[1] != got[0]+"-2" {
		t.Fatalf("stream IDs %v, resent history IDs %v", got, want)
	}
	array := `[{"candidates":[{"content":{"parts":[{"function_call":{"name":"read","args":{"path":"a.go"}},"thought_signature":"turn"}]}}]},` +
		`{"candidates":[{"content":{"parts":[{"function_call":{"name":"read","args":{"path":"a.go"}}}]}}]}]`
	arrayReply, err := DecodeResponseWithRequest(llm.GeminiGenerateContent, []byte(array), []byte(`{"contents":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	arrayIDs := []string{arrayReply.Parts[0].Call.ID, arrayReply.Parts[1].Call.ID}
	if !reflect.DeepEqual(arrayIDs, want) {
		t.Fatalf("array IDs %v, resent history IDs %v", arrayIDs, want)
	}
}

func TestGeminiRequest(t *testing.T) {
	body := `{
  "systemInstruction":{"parts":[{"text":"You are concise."}]},
  "contents":[
    {"role":"user","parts":[{"text":"Describe these."},{"inlineData":{"mimeType":"image/png","data":"AAA"}},{"fileData":{"mimeType":"application/pdf","fileUri":"gs://bucket/a.pdf"}}]},
    {"role":"model","parts":[{"thought":true,"text":"I should inspect them."},{"functionCall":{"name":"inspect","args":{"path":"a.pdf"}}}]},
    {"role":"user","parts":[{"functionResponse":{"name":"inspect","response":{"result":"safe"}}}]},
    {"role":"model","parts":[{"functionCall":{"name":"inspect","args":{"path":"b.pdf"},"id":"provider-id"}}]},
    {"role":"user","parts":[{"functionResponse":{"name":"inspect","response":{"result":"also safe"},"id":"provider-id"}}]}
  ],
  "tools":[{"functionDeclarations":[
    {"name":"inspect","description":"Inspect a file.","parameters":{"type":"object"}},
    {"name":"search","description":"Search.","parameters":{"ignored":true},"parametersJsonSchema":{"type":"object","required":["q"]}}
  ]}],
  "toolConfig":{"functionCallingConfig":{"mode":"AUTO"}},
  "generationConfig":{"responseSchema":{"type":"object"},"responseMimeType":"application/json"},
  "futureField":true
}`
	req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	equalLines(t, "messages", describeMessages(req.Messages), []string{
		`system System text "You are concise."`,
		`user User text "Describe these."`,
		`user Media media image mime=image/png url= data=AAA`,
		`user Media media document mime=application/pdf url=gs://bucket/a.pdf data=`,
		`assistant Assistant reasoning "I should inspect them."`,
		`assistant Assistant call id=gemini:inspect:b94729c1e3c99c42 name=inspect args={"path":"a.pdf"}`,
		`user Result result call=gemini:inspect:b94729c1e3c99c42 error=false [text "{\"result\":\"safe\"}"]`,
		`assistant Assistant call id=provider-id name=inspect args={"path":"b.pdf"}`,
		`user Result result call=provider-id error=false [text "{\"result\":\"also safe\"}"]`,
	})
	equalLines(t, "tools", describeTools(req.Tools), []string{
		`inspect kind=function desc="Inspect a file." params={"type":"object"}`,
		`search kind=function desc="Search." params={"type":"object","required":["q"]}`,
	})
	equalLines(t, "format", req.Format, []string{
		`{"functionCallingConfig":{"mode":"AUTO"}}`,
		`{"type":"object"}`,
		`"application/json"`,
	})
	equalLines(t, "unknown", req.Unknown, []string{"futureField"})
}

func TestGeminiResponse(t *testing.T) {
	body := `{"responseId":"resp-1","modelVersion":"gemini-2.5-pro-001","candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"Checking."},{"text":"Done."},{"functionCall":{"name":"inspect","args":{"path":"a.go"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":7,"cachedContentTokenCount":4,"thoughtsTokenCount":3,"toolUsePromptTokenCount":2,"totalTokenCount":22}}`
	resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != "resp-1" || resp.Model != "gemini-2.5-pro-001" || resp.StopReason != "STOP" {
		t.Errorf("id, model, stop = %q, %q, %q", resp.ID, resp.Model, resp.StopReason)
	}
	if want := (llm.Usage{InputTokens: 12, OutputTokens: 10, CacheRead: 4, CacheReported: true}); resp.Usage != want {
		t.Errorf("usage = %+v, want %+v", resp.Usage, want)
	}
	equalLines(t, "parts", describeResponse(resp), []string{
		`assistant Assistant reasoning "Checking."`,
		`assistant Assistant text "Done."`,
		`assistant Assistant call id=gemini:inspect:724d79a0eb469e0a name=inspect args={"path":"a.go"}`,
	})
}

func TestGeminiStreamResponse(t *testing.T) {
	body := "data: {\"responseId\":\"resp-s\",\"modelVersion\":\"gemini-2.5-flash\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}]}\n\n" +
		"data: {not json}\n\n" +
		"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"},{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"q\":1}}}]}}]}\n\n" +
		"data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"q\":2}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":5,\"cachedContentTokenCount\":8,\"thoughtsTokenCount\":2,\"toolUsePromptTokenCount\":3,\"totalTokenCount\":22}}\n\n"
	resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != "resp-s" || resp.Model != "gemini-2.5-flash" || resp.StopReason != "STOP" || resp.Unread != 1 || resp.UnreadReason == "" {
		t.Errorf("response metadata = %+v", resp)
	}
	if want := (llm.Usage{InputTokens: 23, OutputTokens: 7, CacheRead: 8, CacheReported: true}); resp.Usage != want {
		t.Errorf("usage = %+v, want %+v", resp.Usage, want)
	}
	equalLines(t, "parts", describeResponse(resp), []string{
		`assistant Assistant text "Hello"`,
		`assistant Assistant call id=gemini:lookup:6ae0f660046dadcf name=lookup args={"q":1}`,
		`assistant Assistant call id=gemini:lookup:f39fb134398474c0 name=lookup args={"q":2}`,
	})
}

func TestGeminiArrayResponse(t *testing.T) {
	body := `[{"candidates":[{"content":{"parts":[{"text":"one "}]}}]},{"candidates":[{"content":{"parts":[{"text":"two"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":2,"candidatesTokenCount":2}}]`
	resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Parts) != 1 || resp.Parts[0].Text != "one two" || resp.StopReason != "STOP" {
		t.Errorf("response = %+v", resp)
	}
}

func TestGeminiArrayKeepsPartsBeforeError(t *testing.T) {
	body := `[{"candidates":[{"content":{"parts":[{"text":"working"},{"functionCall":{"name":"read","args":{"path":"a.go"}}}]}}]},` +
		`{"error":{"code":429,"message":"quota exceeded","status":"RESOURCE_EXHAUSTED"}}]`
	resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Parts) != 2 || resp.Unread != 1 || !strings.Contains(resp.UnreadReason, "RESOURCE_EXHAUSTED") {
		t.Fatalf("partial array response = %+v", resp)
	}
	if _, err := DecodeResponse(llm.GeminiGenerateContent, []byte(`[{"error":{"code":429,"message":"quota exceeded","status":"RESOURCE_EXHAUSTED"}}]`)); err == nil {
		t.Fatal("array beginning with an error succeeded")
	}
}

func TestGeminiReplyCallMatchesHistoryResult(t *testing.T) {
	for _, tt := range []struct {
		name   string
		system string
	}{
		{name: "without system instruction"},
		{name: "with system instruction", system: `"systemInstruction":{"parts":[{"text":"Use tools"}]},`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"a.go","line":7}}}]}}]}`
			prior := `{` + tt.system + `"contents":[` +
				`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"a.go","line":7}}}]},` +
				`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"first"}}}]}` +
				`]}`
			resp, err := DecodeResponseWithRequest(llm.GeminiGenerateContent, []byte(reply), []byte(prior))
			if err != nil {
				t.Fatal(err)
			}
			replyID := resp.Parts[0].Call.ID

			body := `{` + tt.system + `"contents":[` +
				`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"a.go","line":7}}}]},` +
				`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"first"}}}]},` +
				`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"a.go","line":7}}}]},` +
				`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"ok"}}}]}` +
				`]}`
			req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
			if err != nil {
				t.Fatal(err)
			}
			calls, results := geminiMessageIDs(req.Messages)
			if len(calls) != 2 || len(results) != 2 || calls[0] == replyID || calls[1] != replyID || results[1] != replyID {
				t.Fatalf("history calls, results, and reply ID = %v, %v, %q", calls, results, replyID)
			}
		})
	}
}

func TestGeminiSignedCallIDIsPositionIndependent(t *testing.T) {
	call := `{"functionCall":{"name":"read","args":{"path":"a.go"}},"thoughtSignature":"signed-turn"}`
	reply := []byte(`{"candidates":[{"content":{"role":"model","parts":[` + call + `]}}]}`)

	withoutRequest, err := DecodeResponse(llm.GeminiGenerateContent, reply)
	if err != nil {
		t.Fatal(err)
	}
	withRequest, err := DecodeResponseWithRequest(llm.GeminiGenerateContent, reply,
		[]byte(`{"contents":[{"role":"user","parts":[{"text":"earlier"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{
		`{"contents":[{"role":"model","parts":[` + call + `]}]}`,
		`{"contents":[{"role":"user","parts":[{"text":"earlier"}]},{"role":"model","parts":[` + call + `]}]}`,
	} {
		req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		calls, _ := geminiMessageIDs(req.Messages)
		if len(calls) != 1 || calls[0] != withoutRequest.Parts[0].Call.ID {
			t.Fatalf("history call IDs = %v, reply ID = %q", calls, withoutRequest.Parts[0].Call.ID)
		}
	}
	if got, want := withRequest.Parts[0].Call.ID, withoutRequest.Parts[0].Call.ID; got != want {
		t.Fatalf("signed reply IDs with and without request = %q, %q", got, want)
	}
}

func TestGeminiContentsLen(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
		want int
		ok   bool
	}{
		{name: "array", body: `{"ignored":{"contents":[1,2]},"contents":[{"role":"user"},{"role":"model"}]}`, want: 2, ok: true},
		{name: "object", body: `{"contents":{"role":"user"}}`, want: 1, ok: true},
		{name: "null", body: `{"contents":null}`, ok: true},
		{name: "missing", body: `{"Contents":[]}`},
		{name: "wrong type", body: `{"contents":"message"}`},
		{name: "malformed other member", body: `{"contents":[],"other":[}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := geminiContentsLen([]byte(tt.body))
			if got != tt.want || ok != tt.ok {
				t.Fatalf("geminiContentsLen = %d, %t, want %d, %t", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestGeminiRequestAwareResponseKeepsProviderID(t *testing.T) {
	resp, err := DecodeResponseWithRequest(llm.GeminiGenerateContent,
		[]byte(`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{},"id":"provider-id"}}]}}]}`),
		[]byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Parts[0].Call.ID; got != "provider-id" {
		t.Fatalf("provider call ID = %q", got)
	}
}

func TestGeminiCallIDCanonicalizesArguments(t *testing.T) {
	decodeID := func(args string) string {
		t.Helper()
		body := `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":` + args + `}}]}}]}`
		resp, err := DecodeResponse(llm.GeminiGenerateContent, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Parts[0].Call.ID
	}
	first := decodeID(`{"path":"a.go","options":{"line":7,"raw":true}}`)
	second := decodeID(`{"options":{"raw":true,"line":7},"path":"a.go"}`)
	if first != second {
		t.Fatalf("IDs for reordered arguments = %q, %q", first, second)
	}
}

func TestGeminiParallelIdenticalCallsPairInOrder(t *testing.T) {
	body := `{"contents":[` +
		`{"role":"model","parts":[` +
		`{"functionCall":{"name":"read","args":{"path":"a.go"}}},` +
		`{"functionCall":{"name":"read","args":{"path":"a.go"}}}` +
		`]},` +
		`{"role":"user","parts":[` +
		`{"functionResponse":{"name":"read","response":{"text":"first"}}},` +
		`{"functionResponse":{"name":"read","response":{"text":"second"}}}` +
		`]}` +
		`]}`
	req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	calls, results := geminiMessageIDs(req.Messages)
	if len(calls) != 2 || len(results) != 2 {
		t.Fatalf("calls, results = %v, %v", calls, results)
	}
	if calls[0] == calls[1] || calls[1] != calls[0]+"-2" {
		t.Fatalf("parallel call IDs = %v", calls)
	}
	if results[0] != calls[0] || results[1] != calls[1] {
		t.Fatalf("result IDs %v do not pair with calls %v", results, calls)
	}
}

func TestGeminiSkimMemoKeepsElementLocalIDs(t *testing.T) {
	first := `{"contents":[` +
		`{"role":"user","parts":[{"text":"first"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"old.go"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"old"}}}]}` +
		`]}`
	if _, err := SkimRequest(llm.GeminiGenerateContent, []byte(first)); err != nil {
		t.Fatal(err)
	}
	second := `{"contents":[` +
		`{"role":"user","parts":[{"text":"first"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"old.go"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"old"}}}]},` +
		`{"role":"user","parts":[{"text":"next"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"new.go"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"new"}}}]}` +
		`]}`
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, []byte(second))
	if err != nil {
		t.Fatal(err)
	}
	full, err := DecodeRequest(llm.GeminiGenerateContent, []byte(second))
	if err != nil {
		t.Fatal(err)
	}
	skimCalls, skimResults := geminiMessageIDs(skimmed.Messages)
	fullCalls, fullResults := geminiMessageIDs(full.Messages[4:])
	if strings.Join(skimCalls, ",") != strings.Join(fullCalls, ",") || strings.Join(skimResults, ",") != strings.Join(fullResults, ",") {
		t.Fatalf("skim IDs (%v, %v), full tail IDs (%v, %v)", skimCalls, skimResults, fullCalls, fullResults)
	}
	if len(skimCalls) != 1 || len(skimResults) != 1 || skimCalls[0] != skimResults[0] {
		t.Fatalf("new skim call/result IDs = %v, %v", skimCalls, skimResults)
	}

	// Run it again: gaveUp memo hits reparse Gemini elements, and element-local derivation must
	// produce the same IDs.
	again, err := SkimRequest(llm.GeminiGenerateContent, []byte(second))
	if err != nil {
		t.Fatal(err)
	}
	againCalls, againResults := geminiMessageIDs(again.Messages)
	if strings.Join(againCalls, ",") != strings.Join(skimCalls, ",") || strings.Join(againResults, ",") != strings.Join(skimResults, ",") {
		t.Fatalf("replayed IDs (%v, %v), first skim IDs (%v, %v)", againCalls, againResults, skimCalls, skimResults)
	}
}

func TestGeminiExplicitResultIDIsUntouched(t *testing.T) {
	body := `{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{},"id":"call-id"}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{},"id":"call-id"}}]}` +
		`]}`
	req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Messages[1].Parts[0].Result.CallID; got != "call-id" {
		t.Fatalf("explicit result ID = %q", got)
	}
}

func TestGeminiUnmatchedExplicitResultIDAfterTextOnlyModelTurnIsUntouched(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"text":"No tool needed."}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{},"id":"sent-result-id"}}]}` +
		`]}`)

	full, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Expand(llm.GeminiGenerateContent, skimmed, 0); err != nil {
		t.Fatal(err)
	}

	for name, req := range map[string]*llm.Request{"full": full, "expanded": skimmed} {
		_, results := geminiMessageIDs(req.Messages)
		if len(results) != 1 || results[0] != "sent-result-id" {
			t.Fatalf("%s result IDs = %v", name, results)
		}
	}
}

func TestGeminiCLIResultIDBindsToGeneratedCallID(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"a.go"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"text":"ok"},"id":"read-1730000000000-random"}}]}` +
		`]}`)
	full, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	calls, results := geminiMessageIDs(full.Messages)
	if len(calls) != 1 || !reflect.DeepEqual(results, calls) {
		t.Fatalf("full calls and results = %v, %v", calls, results)
	}

	skimmed, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Expand(llm.GeminiGenerateContent, skimmed, 0); err != nil {
		t.Fatal(err)
	}
	skimCalls, skimResults := geminiMessageIDs(skimmed.Messages)
	if !reflect.DeepEqual(skimCalls, calls) || !reflect.DeepEqual(skimResults, results) {
		t.Fatalf("skim calls and results = %v, %v; full = %v, %v", skimCalls, skimResults, calls, results)
	}
}

func TestGeminiMixedExplicitResultIDsBindByNameAndOrder(t *testing.T) {
	body := `{"contents":[` +
		`{"role":"model","parts":[` +
		`{"functionCall":{"name":"read","args":{"path":"a.go"},"id":"provider-id"}},` +
		`{"functionCall":{"name":"read","args":{"path":"b.go"}}}` +
		`]},` +
		`{"role":"user","parts":[` +
		`{"functionResponse":{"name":"read","response":{"text":"a"},"id":"provider-id"}},` +
		`{"functionResponse":{"name":"read","response":{"text":"b"},"id":"read-1730000000000-random"}}` +
		`]}` +
		`]}`
	req, err := DecodeRequest(llm.GeminiGenerateContent, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	calls, results := geminiMessageIDs(req.Messages)
	if len(calls) != 2 || !reflect.DeepEqual(results, calls) || calls[0] != "provider-id" {
		t.Fatalf("calls and results = %v, %v", calls, results)
	}
}

func TestGeminiTrimmedPrefixKeepsPredecessorScopedCallIDs(t *testing.T) {
	fullBody := []byte(`{"contents":[` +
		`{"role":"user","parts":[{"text":"discard me"}]},` +
		`{"role":"model","parts":[{"text":"old reply"}]},` +
		`{"role":"user","parts":[{"text":"run tests"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"exec_command","args":{"cmd":"go test ./..."}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"exec_command","response":{"output":"ok"}}}]}` +
		`]}`)
	trimmedBody := []byte(`{"contents":[` +
		`{"role":"user","parts":[{"text":"run tests"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"exec_command","args":{"cmd":"go test ./..."}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"exec_command","response":{"output":"ok"}}}]}` +
		`]}`)
	decode := func(body []byte, skim bool) (calls, results []string) {
		t.Helper()
		var req *llm.Request
		var err error
		if skim {
			req, err = SkimRequest(llm.GeminiGenerateContent, body)
		} else {
			req, err = DecodeRequest(llm.GeminiGenerateContent, body)
		}
		if err != nil {
			t.Fatal(err)
		}
		if skim {
			if err := Expand(llm.GeminiGenerateContent, req, 0); err != nil {
				t.Fatal(err)
			}
		}
		return geminiMessageIDs(req.Messages)
	}
	for _, skim := range []bool{false, true} {
		fullCalls, fullResults := decode(fullBody, skim)
		trimmedCalls, trimmedResults := decode(trimmedBody, skim)
		if len(fullCalls) != 1 || !reflect.DeepEqual(trimmedCalls, fullCalls) ||
			!reflect.DeepEqual(fullResults, fullCalls) || !reflect.DeepEqual(trimmedResults, fullCalls) {
			t.Fatalf("skim %t: full calls/results %v/%v, trimmed %v/%v", skim, fullCalls, fullResults, trimmedCalls, trimmedResults)
		}
	}
}

func geminiMessageIDs(messages []llm.Message) (calls, results []string) {
	for _, message := range messages {
		if message.Elided {
			continue
		}
		for _, part := range message.Parts {
			switch part.Kind {
			case llm.PartToolCall:
				calls = append(calls, part.Call.ID)
			case llm.PartToolResult:
				results = append(results, part.Result.CallID)
			}
		}
	}
	return calls, results
}

func TestGeminiErrors(t *testing.T) {
	if _, err := DecodeResponse(llm.GeminiGenerateContent, []byte(`{"error":{"code":429,"message":"quota exceeded","status":"RESOURCE_EXHAUSTED"}}`)); err == nil || !strings.Contains(err.Error(), "RESOURCE_EXHAUSTED: quota exceeded") {
		t.Fatalf("provider error = %v", err)
	}
	want := `{"error":{"code":403,"message":"blocked","status":"PERMISSION_DENIED"}}`
	if got := string(gemini{}.ErrorBody(403, "blocked")); got != want {
		t.Errorf("ErrorBody = %s, want %s", got, want)
	}
}
