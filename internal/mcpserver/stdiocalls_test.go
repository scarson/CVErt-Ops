// ABOUTME: Tests of the stdio session's unanswered calls: what is held as unanswered, what stops holding it, and when a
// ABOUTME: wait for the last answer ends.
package mcpserver

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestStdioUnansweredCalls(t *testing.T) {
	t.Parallel()
	const (
		call         = `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`
		largeCall    = `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/list"}`
		notification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	)
	for _, tc := range []struct {
		name          string
		read, written []string
		want          bool
	}{
		{"a call not answered", []string{call}, nil, true},
		{"a call answered with a result", []string{call}, []string{`{"jsonrpc":"2.0","id":"a","result":{}}`}, false},
		{"a call answered with an error", []string{call}, []string{`{"jsonrpc":"2.0","id":"a","error":{"code":-32603,"message":"x"}}`}, false},
		{"another call answered", []string{call}, []string{`{"jsonrpc":"2.0","id":"b","result":{}}`}, true},
		{"a notification", []string{notification}, nil, false},
		{"a notification written", []string{call}, []string{notification}, true},
		{"a subscription", []string{listenFrame}, nil, false},
		{"a call the host cancelled", []string{call,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a"}}`}, nil, false},
		{"a call with a large numeric ID the host cancelled", []string{largeCall,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9007199254740993}}`}, nil, false},
		{"another call cancelled", []string{largeCall,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9007199254740992}}`}, nil, true},
		{"a second call with the ID, one answered", []string{call, call}, []string{`{"jsonrpc":"2.0","id":"a","result":{}}`}, true},
		{"a second call with the ID, both answered", []string{call, call},
			[]string{`{"jsonrpc":"2.0","id":"a","result":{}}`, `{"jsonrpc":"2.0","id":"a","result":{}}`}, false},
		{"a cancellation of the ID's string form", []string{largeCall,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"9007199254740993"}}`}, nil, true},
		{"a cancellation of a null ID", []string{call,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":null}}`}, nil, true},
		{"a cancellation whose member name differs in case", []string{call,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestid":"a"}}`}, nil, true},
		{"a cancellation whose reason is not a string", []string{call,
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a","reason":1}}`}, nil, true},
		{"a cancellation sent as a call", []string{call,
			`{"jsonrpc":"2.0","id":"c","method":"notifications/cancelled","params":{"requestId":"a"}}`},
			[]string{`{"jsonrpc":"2.0","id":"c","error":{"code":-32600,"message":"x"}}`}, false},
		{"a cancellation without an ID", []string{call, `{"jsonrpc":"2.0","method":"notifications/cancelled"}`}, nil, true},
	} {
		u := newUnansweredCalls()
		for _, frame := range tc.read {
			msg, err := jsonrpc.DecodeMessage([]byte(frame))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			u.read(msg)
		}
		drained := u.wait()
		for _, frame := range tc.written {
			u.written([]byte(frame + "\n"))
		}
		ended := false
		select {
		case <-drained:
			ended = true
		default:
		}
		if u.remaining() != tc.want || ended == tc.want {
			t.Errorf("%s: unanswered %v, wait ended %v; want unanswered %v", tc.name, u.remaining(), ended, tc.want)
		}
	}
}

// TestStdioCancelledID checks cancelledID, and the IDs calls are counted by, against the SDK: a
// session ends cleanly exactly when each call was answered or cancelled by the SDK too.
func TestStdioCancelledID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id, params string
		want       bool
	}{
		{`7`, `{"requestId":7}`, true},
		{`7`, `{"requestId":7.0,"reason":"x","_meta":{"a":1}}`, true},
		{`7.0`, `{"requestId":7,"reason":null}`, true},
		{`0`, `{"requestId":0}`, true},
		{`""`, `{"requestId":""}`, true},
		{`"7"`, `{"requestId":"7"}`, true},
		{`9007199254740993`, `{"requestId":9007199254740993}`, true},
		{`9007199254740993`, `{"requestId":9007199254740992}`, false},
		{`7`, `{"requestId":"7"}`, false},
		{`7`, `{"requestId":null}`, false},
		{`7`, `{"requestId":[7]}`, false},
		{`7`, `{"requestID":7}`, false},
		{`7`, `{"requestId":7,"reason":1}`, false},
		{`7`, `{"requestId":7,"_meta":1}`, false},
		{`7`, `[7]`, false},
		{`7`, `{}`, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			call := strings.Replace(advisoryFrame(1), `"id":1`, `"id":`+tc.id, 1)
			msg, err := jsonrpc.DecodeMessage([]byte(call))
			if err != nil {
				t.Fatalf("%s: %v", tc.id, err)
			}
			id, ok := cancelledID([]byte(tc.params))
			if got := ok && id == msg.(*jsonrpc.Request).ID; got != tc.want {
				t.Errorf("%s cancels %s: %v, want %v", tc.params, tc.id, got, tc.want)
			}
			ended := false
			s := stdioTestServer(t, newTestCatalogOnly(t), roundTripFunc(func(r *http.Request) (*http.Response, error) {
				res, err := slowAnswer(time.Second)(r)
				ended = err != nil
				return res, err
			}))
			stdin, stdinW := io.Pipe()
			s.stdin, s.stdout = stdin, &lockedBuffer{}
			served := make(chan error, 1)
			go func() { served <- s.Serve(t.Context(), memberIdentity()) }()
			_, _ = io.WriteString(stdinW, call+"\n")
			synctest.Wait()
			_, _ = io.WriteString(stdinW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":`+tc.params+"}\n")
			_ = stdinW.Close()
			if err := <-served; err != nil {
				t.Errorf("%s after %s: Serve = %v, want nil", tc.params, tc.id, err)
			}
			if ended != tc.want {
				t.Errorf("%s: the SDK cancelled %s: %v, want %v", tc.params, tc.id, ended, tc.want)
			}
		})
	}
}
