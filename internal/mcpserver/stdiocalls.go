// ABOUTME: The stdio session's unanswered calls: which requests read from the input still wait for a response, so that
// ABOUTME: the end of the input reaches the SDK, which cancels every running request on it, only once they are answered.
package mcpserver

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// unansweredCalls counts, by ID, the calls read from the input whose response has not been
// written. A subscriptions/listen call is not held: it is answered only as the session ends.
// Nor is a call the host cancelled, which the SDK may leave without a response.
//
// It counts because a host may send an answered call's ID again before the write of that
// answer has returned here. A call with the ID of one still running gets no response from the
// SDK, and stays unanswered.
type unansweredCalls struct {
	mu  sync.Mutex
	ids map[jsonrpc.ID]int
	// drained is set by wait while a call is left, and closed with the last one.
	drained chan struct{}
}

func newUnansweredCalls() *unansweredCalls {
	return &unansweredCalls{ids: map[jsonrpc.ID]int{}}
}

// read records msg, read from the input, before the SDK sees it.
func (u *unansweredCalls) read(msg jsonrpc.Message) {
	req, ok := msg.(*jsonrpc.Request)
	if !ok {
		return
	}
	if req.IsCall() && req.Method != "subscriptions/listen" {
		u.mu.Lock()
		u.ids[req.ID]++
		u.mu.Unlock()
	}
	// The SDK takes a cancellation from a call of this method too.
	if req.Method == "notifications/cancelled" {
		if id, ok := cancelledID(req.Params); ok {
			u.mu.Lock()
			defer u.mu.Unlock()
			u.remove(id)
		}
	}
}

// cancelledID returns the ID that params, those of a notifications/cancelled, cancel, and
// whether the SDK acts on them: it matches member names exactly, cancels nothing when a member
// has another type than mcp.CancelledParams gives it, and keeps a number as written.
func cancelledID(params []byte) (jsonrpc.ID, bool) {
	var p struct {
		Meta      map[string]any `json:"_meta"`
		Reason    string         `json:"reason"`
		RequestID jsontext.Value `json:"requestId"`
	}
	if err := jsonv2.Unmarshal(params, &p); err != nil {
		return jsonrpc.ID{}, false
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(p.RequestID))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return jsonrpc.ID{}, false
	}
	id, err := jsonrpc.MakeID(value)
	return id, err == nil
}

// written records frame, a message written to the output.
func (u *unansweredCalls) written(frame []byte) {
	if msg, err := jsonrpc.DecodeMessage(frame); err == nil {
		if res, ok := msg.(*jsonrpc.Response); ok {
			u.mu.Lock()
			defer u.mu.Unlock()
			if u.ids[res.ID] > 1 {
				u.ids[res.ID]--
				return
			}
			u.remove(res.ID)
		}
	}
}

// remove stops holding every call with the ID. u.mu is held.
func (u *unansweredCalls) remove(id jsonrpc.ID) {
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
