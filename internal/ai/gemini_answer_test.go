// ABOUTME: Tests how the Gemini adapter judges API responses: blocked prompts, unfinished
// ABOUTME: answers and token counts. A local HTTP server stands in for the Gemini API.
package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/genai"
)

// contentMarker stands for prompt or answer content, which no error may quote.
const contentMarker = "zz-content-of-the-prompt"

// geminiAnswering returns a GeminiClient whose API answers every request with body.
func geminiAnswering(t *testing.T, body string) *GeminiClient {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	client, err := genai.NewClient(context.Background(), &genai.ClientConfig{
		APIKey:      "test-key",
		Backend:     genai.BackendGeminiAPI,
		HTTPClient:  ts.Client(),
		HTTPOptions: genai.HTTPOptions{BaseURL: ts.URL},
	})
	if err != nil {
		t.Fatalf("genai.NewClient: %v", err)
	}
	return &GeminiClient{apiKey: "test-key", model: "test-model", timeout: 10 * time.Second, client: client}
}

// geminiMethods calls each LLMClient method and returns what the two have in common.
var geminiMethods = map[string]func(*GeminiClient) (answer string, inputTokens, outputTokens int, err error){
	"GenerateStructuredQuery": func(g *GeminiClient) (string, int, int, error) {
		r, err := g.GenerateStructuredQuery(context.Background(), contentMarker)
		return string(r.QueryJSON), r.InputTokens, r.OutputTokens, err
	},
	"Summarize": func(g *GeminiClient) (string, int, int, error) {
		r, err := g.Summarize(context.Background(), CVESummaryInput{CVEID: "CVE-2024-0001", Description: contentMarker})
		return r.Summary, r.InputTokens, r.OutputTokens, err
	},
}

const geminiUsage = `"usageMetadata":{"promptTokenCount":11,"candidatesTokenCount":5}`

func TestGemini_RefusesUnfinishedAnswers(t *testing.T) {
	t.Parallel()
	// The text is valid JSON, so only the reason the answer ended can refuse it.
	candidate := func(finish string) string {
		return `{"candidates":[{"content":{"role":"model","parts":[{"text":"{}"}]}` + finish + `}],` + geminiUsage + `}`
	}
	cases := []struct {
		name, body, wantReason string
	}{
		{
			"blocked prompt",
			`{"promptFeedback":{"blockReason":"PROHIBITED_CONTENT","blockReasonMessage":"` + contentMarker + `"},` + geminiUsage + `}`,
			"PROHIBITED_CONTENT",
		},
		{"no candidates", `{` + geminiUsage + `}`, "no candidates"},
		{"cut off at the token limit", candidate(`,"finishReason":"MAX_TOKENS"`), "MAX_TOKENS"},
		{"blocked answer", candidate(`,"finishReason":"SAFETY","finishMessage":"` + contentMarker + `"`), "SAFETY"},
		{"recitation", candidate(`,"finishReason":"RECITATION"`), "RECITATION"},
		{"reason this version does not know", candidate(`,"finishReason":"SOMETHING_ELSE"`), "SOMETHING_ELSE"},
		{"no finish reason", candidate(``), "finish"},
	}
	for _, tc := range cases {
		for method, call := range geminiMethods {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				t.Parallel()
				answer, in, out, err := call(geminiAnswering(t, tc.body))
				if err == nil {
					t.Fatalf("answer %q accepted, want an error", answer)
				}
				if !strings.Contains(err.Error(), tc.wantReason) {
					t.Errorf("error %q does not give the reason %q", err, tc.wantReason)
				}
				if strings.Contains(err.Error(), contentMarker) {
					t.Errorf("error %q quotes content", err)
				}
				if answer != "" {
					t.Errorf("answer = %q beside the error, want none", answer)
				}
				if in != 11 || out != 5 {
					t.Errorf("tokens = %d in, %d out; want 11 and 5: the provider bills the call", in, out)
				}
			})
		}
	}
}

func TestGemini_ReturnsFinishedAnswers(t *testing.T) {
	t.Parallel()
	const body = `{"candidates":[{"content":{"role":"model","parts":[{"text":"{\"logic\":\"and\"}"}]},"finishReason":"STOP"}],` + geminiUsage + `}`
	for method, call := range geminiMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			answer, in, out, err := call(geminiAnswering(t, body))
			if err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if answer != `{"logic":"and"}` || in != 11 || out != 5 {
				t.Errorf("got %q with %d and %d tokens, want the text with 11 and 5", answer, in, out)
			}
		})
	}
}

// TestGemini_InvalidQueryJSONKeepsTokenCounts covers a finished answer that is no JSON.
func TestGemini_InvalidQueryJSONKeepsTokenCounts(t *testing.T) {
	t.Parallel()
	for name, parts := range map[string]string{"not JSON": `[{"text":"{\"logic\":"}]`, "no text": `[]`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := geminiAnswering(t, `{"candidates":[{"content":{"parts":`+parts+`},"finishReason":"STOP"}],`+geminiUsage+`}`)
			r, err := g.GenerateStructuredQuery(context.Background(), "q")
			if err == nil {
				t.Fatal("answer accepted, want an error")
			}
			if r.InputTokens != 11 || r.OutputTokens != 5 {
				t.Errorf("tokens = %d in, %d out; want 11 and 5", r.InputTokens, r.OutputTokens)
			}
		})
	}
}
