// ABOUTME: Tests of the stdio session's unanswered calls: what is held as unanswered, what stops holding it, and when a
// ABOUTME: wait for the last answer ends.
package mcpserver

import (
	"testing"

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
