// ABOUTME: Tests how the Gemini adapter judges API responses: blocked prompts, unfinished
// ABOUTME: answers and token counts. A local HTTP server stands in for the Gemini API.
package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/genai"
)

// contentMarker stands for prompt or answer content, which no error may quote.
const contentMarker = "zz-content-of-the-prompt"

// geminiAnswering returns a GeminiClient whose API answers every request with body.
func geminiAnswering(t *testing.T, body string) *GeminiClient {
	t.Helper()
	return geminiAnsweringStatus(t, http.StatusOK, body)
}

// geminiAnsweringStatus is geminiAnswering with an HTTP status other than 200.
func geminiAnsweringStatus(t *testing.T, status int, body string) *GeminiClient {
	t.Helper()
	return geminiServedBy(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// geminiServedBy returns a GeminiClient whose API is handler.
func geminiServedBy(t *testing.T, handler http.HandlerFunc) *GeminiClient {
	t.Helper()
	ts := httptest.NewServer(handler)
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
				if cut := strings.HasPrefix(tc.name, "cut off"); errors.Is(err, ErrAnswerCut) != cut {
					t.Errorf("error %q is ErrAnswerCut: %v, want %v", err, !cut, cut)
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

// TestGemini_LimitsTheOutput checks that every request names the most tokens its answer may
// have, so that no question makes the model write until its own limit.
func TestGemini_LimitsTheOutput(t *testing.T) {
	t.Parallel()
	for method, want := range map[string]int{"GenerateStructuredQuery": 8192, "Summarize": 6656} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			var request struct {
				GenerationConfig struct {
					MaxOutputTokens int `json:"maxOutputTokens"`
				} `json:"generationConfig"`
			}
			g := geminiServedBy(t, func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("read the request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{}"}]},"finishReason":"STOP"}]}`))
			})
			if _, _, _, err := geminiMethods[method](g); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if got := request.GenerationConfig.MaxOutputTokens; got != want {
				t.Errorf("maxOutputTokens = %d, want %d", got, want)
			}
		})
	}
}

// TestGemini_DoesNotContinueAnAnswer checks that one call is one request to the API: the SDK can
// continue an answer that reached the API's limit with further requests, each billed.
func TestGemini_DoesNotContinueAnAnswer(t *testing.T) {
	t.Parallel()
	for method, call := range geminiMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			g := geminiServedBy(t, func(w http.ResponseWriter, _ *http.Request) {
				finish := `"finishReason":"CONTINUATION","continuationToken":"dG9rZW4="`
				if requests.Add(1) > 1 {
					finish = `"finishReason":"STOP"`
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{}"}]},` + finish + `}],` + geminiUsage + `}`))
			})
			_, in, out, err := call(g)
			if !errors.Is(err, ErrAnswerCut) {
				t.Errorf("error = %v, want ErrAnswerCut", err)
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("the API got %d requests, want 1", n)
			}
			if in != 11 || out != 5 {
				t.Errorf("tokens = %d in, %d out; want 11 and 5", in, out)
			}
		})
	}
}

// TestGemini_LeavesModelTuningAlone checks that no request sets a sampling parameter, which
// current models ignore and coming ones refuse, or a thinking level, which not every model has.
func TestGemini_LeavesModelTuningAlone(t *testing.T) {
	t.Parallel()
	for method, call := range geminiMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			var request struct {
				GenerationConfig map[string]json.RawMessage `json:"generationConfig"`
			}
			g := geminiServedBy(t, func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("read the request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{}"}]},"finishReason":"STOP"}]}`))
			})
			if _, _, _, err := call(g); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if len(request.GenerationConfig) == 0 {
				t.Fatal("the request has no generationConfig")
			}
			for _, field := range []string{"temperature", "topP", "topK", "candidateCount", "thinkingConfig"} {
				if value, ok := request.GenerationConfig[field]; ok {
					t.Errorf("the request sets %s to %s", field, value)
				}
			}
		})
	}
}

// TestGemini_NamesAMissingModel checks that the error for a model that does not exist, or was
// shut down, tells the operator which model and which setting it is about.
func TestGemini_NamesAMissingModel(t *testing.T) {
	t.Parallel()
	const body = `{"error":{"code":404,"message":"models/test-model is not found: ` + contentMarker + `","status":"NOT_FOUND"}}`
	for method, call := range geminiMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := call(geminiAnsweringStatus(t, http.StatusNotFound, body))
			if !errors.Is(err, ErrModelNotFound) {
				t.Fatalf("error = %v, want ErrModelNotFound", err)
			}
			for _, want := range []string{`"test-model"`, "GEMINI_MODEL", "404 NOT_FOUND"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %s", err, want)
				}
			}
			if strings.Contains(err.Error(), contentMarker) {
				t.Errorf("error %q quotes content", err)
			}
			if _, _, _, err := call(geminiAnsweringStatus(t, http.StatusTooManyRequests, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED"}}`)); err == nil || errors.Is(err, ErrModelNotFound) {
				t.Errorf("error of a 429 = %v, want one that is not ErrModelNotFound", err)
			}
		})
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

// TestGemini_ErrorsDoNotQuoteContent covers calls that fail before there is an answer. The
// API's message and a body that cannot be read can both repeat the prompt.
func TestGemini_ErrorsDoNotQuoteContent(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		status     int
		body       string
		wantReason string
	}{
		{
			"API error", http.StatusBadRequest,
			`{"error":{"code":400,"message":"invalid argument: ` + contentMarker + `","status":"INVALID_ARGUMENT","details":[{"field":"` + contentMarker + `"}]}}`,
			"400 INVALID_ARGUMENT",
		},
		{"error of a proxy", http.StatusForbidden, `<html>` + contentMarker + `</html>`, "403"},
		{"unreadable answer", http.StatusOK, `{"candidates":[{"content":"` + contentMarker, "cannot be read"},
		{"answer is no JSON", http.StatusOK, `{"candidates":[{"content":{"parts":[{"text":"` + contentMarker + `"}]},"finishReason":"STOP"}]}`, "invalid JSON"},
	}
	for _, tc := range cases {
		for method, call := range geminiMethods {
			if method == "Summarize" && tc.wantReason == "invalid JSON" {
				continue // a summary is plain text
			}
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				t.Parallel()
				_, _, _, err := call(geminiAnsweringStatus(t, tc.status, tc.body))
				if err == nil {
					t.Fatal("the call succeeded, want an error")
				}
				if !strings.Contains(err.Error(), tc.wantReason) {
					t.Errorf("error %q does not give the reason %q", err, tc.wantReason)
				}
				if strings.Contains(err.Error(), contentMarker) {
					t.Errorf("error %q quotes content", err)
				}
				if got, want := errors.Is(err, ErrAnswerUnread), tc.wantReason == "cannot be read"; got != want {
					t.Errorf("error %q is ErrAnswerUnread = %v, want %v", err, got, want)
				}
			})
		}
	}
}

// TestGemini_FailedCallKeepsItsCause checks that a caller can tell a timeout and an
// unreachable API from an API error.
func TestGemini_FailedCallKeepsItsCause(t *testing.T) {
	t.Parallel()
	for method, call := range geminiMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			slow := geminiAnswering(t, `{}`)
			slow.timeout = time.Nanosecond
			if _, _, _, err := call(slow); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error of a call that timed out = %v, want context.DeadlineExceeded", err)
			}
			stalled := geminiServedBy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"candidates":[`))
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
			})
			stalled.timeout = 200 * time.Millisecond
			if _, _, _, err := call(stalled); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error of a call that timed out within the answer = %v, want context.DeadlineExceeded", err)
			}
		})
	}
}

// TestGemini_CountsThinkingTokens checks that the answer's tokens include the model's thinking,
// which is billed as output, and that no token is counted twice: the input and output counts add
// up to the total the API gives, and cached prompt tokens are part of the prompt's.
func TestGemini_CountsThinkingTokens(t *testing.T) {
	t.Parallel()
	const usage = `"usageMetadata":{"promptTokenCount":11,"cachedContentTokenCount":4,"candidatesTokenCount":5,"thoughtsTokenCount":70,"totalTokenCount":86}`
	for name, tc := range map[string]struct {
		body    string
		wantErr bool
	}{
		"finished": {`{"candidates":[{"content":{"parts":[{"text":"thinking","thought":true},{"text":"{}"}]},"finishReason":"STOP"}],` + usage + `}`, false},
		"cut off":  {`{"candidates":[{"content":{"parts":[{"text":"{}"}]},"finishReason":"MAX_TOKENS"}],` + usage + `}`, true},
	} {
		for method, call := range geminiMethods {
			t.Run(name+"/"+method, func(t *testing.T) {
				t.Parallel()
				answer, in, out, err := call(geminiAnswering(t, tc.body))
				if (err != nil) != tc.wantErr {
					t.Fatalf("error = %v, want one: %v", err, tc.wantErr)
				}
				if !tc.wantErr && answer != "{}" {
					t.Errorf("answer = %q, want {} without the thinking", answer)
				}
				if in != 11 || out != 75 || in+out != 86 {
					t.Errorf("tokens = %d in, %d out; want 11 and 75", in, out)
				}
			})
		}
	}
}
