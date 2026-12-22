// ABOUTME: The stdio session's unanswered calls: which requests read from the input still wait for a response, so that
// ABOUTME: the end of the input reaches the SDK, which cancels every running request on it, only once they are answered.
package mcpserver

import (
	"bytes"
	"encoding/json"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// unansweredCalls holds the IDs of the calls read from the input whose response has not been
// written. A subscriptions/listen call is not held: it is answered only as the session ends.
// Nor is a call the host cancelled, which the SDK may leave without a response.
type unansweredCalls struct {
	mu  sync.Mutex
	ids map[jsonrpc.ID]struct{}
	// drained is set by wait while a call is left, and closed with the last one.
	drained chan struct{}
}

func newUnansweredCalls() *unansweredCalls {
	return &unansweredCalls{ids: map[jsonrpc.ID]struct{}{}}
}

// read records msg, read from the input, before the SDK sees it.
func (u *unansweredCalls) read(msg jsonrpc.Message) {
	req, ok := msg.(*jsonrpc.Request)
	if !ok {
		return
	}
	switch {
	case req.IsCall() && req.Method != "subscriptions/listen":
		u.mu.Lock()
		defer u.mu.Unlock()
		u.ids[req.ID] = struct{}{}
	case req.Method == "notifications/cancelled":
		var params struct {
			RequestID any `json:"requestId"`
		}
		// A number is kept as written, as the SDK decodes the ID it cancels.
		dec := json.NewDecoder(bytes.NewReader(req.Params))
		dec.UseNumber()
		if err := dec.Decode(&params); err != nil {
			return
		}
		if id, err := jsonrpc.MakeID(params.RequestID); err == nil {
			u.remove(id)
		}
	}
}

// written records frame, a message written to the output.
func (u *unansweredCalls) written(frame []byte) {
	if msg, err := jsonrpc.DecodeMessage(frame); err == nil {
		if res, ok := msg.(*jsonrpc.Response); ok {
			u.remove(res.ID)
		}
	}
}

func (u *unansweredCalls) remove(id jsonrpc.ID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.ids, id)
	if len(u.ids) == 0 && u.drained != nil {
		close(u.drained)
		u.drained = nil
	}
}

// wait returns a channel that is closed once no call is left. It is called once, after the
// last read.
func (u *unansweredCalls) wait() <-chan struct{} {
	drained := make(chan struct{})
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ids) == 0 {
		close(drained)
	} else {
		u.drained = drained
	}
	return drained
}

// remaining reports whether a call is left.
func (u *unansweredCalls) remaining() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.ids) > 0
}
