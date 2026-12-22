// ABOUTME: The stdio output owner: one goroutine writes stdout, a frame holding the key is never forwarded, a failed write
// ABOUTME: is a fixed fatal error, and shutdown abandons a blocked write instead of waiting for it.
package mcpserver

import (
	"bytes"
	"errors"
	"io"
	"sync"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// ErrOutputHeldKey ends a stdio session one of whose outgoing messages held the configured key.
var ErrOutputHeldKey = errors.New("an outgoing message held the configured API key; it was not written and the session was stopped")

// ErrOutputFailed ends a stdio session whose output could not be written.
var ErrOutputFailed = errors.New("writing the output failed")

// errOutputStopped is what a refused or failed Write returns to the SDK. It is never io.EOF,
// which the SDK reads as a clean end of the session.
var errOutputStopped = errors.New("mcpserver: the output is stopped")

// outFrame is one frame handed to the output goroutine, and where its outcome is acknowledged.
type outFrame struct {
	data []byte
	ack  chan error
}

// outputOwner owns stdout: a single goroutine writes it, one frame at a time, and Write returns
// only when that goroutine acknowledges the frame as written, or with errOutputStopped when the
// write failed, shutdown began, or the output had already failed.
//
// The SDK's IO transport writes one message and its newline per Write. Before a frame is handed
// over it is checked for the configured key, in its bytes and in its decoded JSON strings; a
// frame that holds it is not written at all, and stops the output. Any failed write, a short
// one included, is fatal. A fatal failure is recorded first, then the output is shut down and
// onFatal is called; no lock is held across either.
//
// Shutdown is independent of the SDK: a Write that waits for a blocked underlying write returns
// at once, and the frame counts as undelivered. The frame's bytes were copied, so the caller may
// reuse its slice even when the abandoned write completes later.
type outputOwner struct {
	out     io.Writer
	client  *apiclient.Client
	onFatal func()

	submit    chan *outFrame
	stop      chan struct{}
	stopOnce  sync.Once
	ownerDone chan struct{}

	// onWritten, when set, runs with each frame that was written whole, before Write returns. It
	// is set before the first Write.
	onWritten func(frame []byte)
	// afterAck, when set, runs after the output goroutine has acknowledged a frame.
	afterAck func()

	mu          sync.Mutex
	fatal       error
	undelivered bool
}

// newOutputOwner starts the output goroutine on out. client holds the key every frame is
// checked against.
func newOutputOwner(out io.Writer, client *apiclient.Client, onFatal func()) *outputOwner {
	o := &outputOwner{
		out:       out,
		client:    client,
		onFatal:   onFatal,
		submit:    make(chan *outFrame),
		stop:      make(chan struct{}),
		ownerDone: make(chan struct{}),
	}
	go o.run()
	return o
}

// run writes the frames handed to it until shutdown or the first failure. A frame received as
// shutdown begins is not written.
func (o *outputOwner) run() {
	defer close(o.ownerDone)
	for {
		select {
		case <-o.stop:
			return
		case f := <-o.submit:
			select {
			case <-o.stop:
				f.ack <- errOutputStopped
				return
			default:
			}
			n, err := o.out.Write(f.data)
			if err == nil && n < len(f.data) {
				err = io.ErrShortWrite
			}
			if err != nil {
				o.writeFailed()
				f.ack <- err
				return
			}
			f.ack <- nil
			if o.afterAck != nil {
				o.afterAck()
			}
		}
	}
}

// Write hands p, copied, to the output goroutine and waits for its outcome. It returns len(p)
// only when p was written whole.
func (o *outputOwner) Write(p []byte) (int, error) {
	if o.client.ContainsKey(string(p)) || jsonHoldsKey(o.client, p) {
		o.fail(ErrOutputHeldKey)
		return 0, errOutputStopped
	}
	f := &outFrame{data: bytes.Clone(p), ack: make(chan error, 1)}
	select {
	case o.submit <- f:
	case <-o.stop:
		o.markUndelivered()
		return 0, errOutputStopped
	}
	select {
	case err := <-f.ack:
		return o.acknowledged(err, p)
	case <-o.stop:
		// An acknowledgement already made wins over a shutdown that came after it.
		select {
		case err := <-f.ack:
			return o.acknowledged(err, p)
		default:
			o.markUndelivered()
			return 0, errOutputStopped
		}
	}
}

// acknowledged is Write's result for the frame p, which the output goroutine answered with err.
func (o *outputOwner) acknowledged(err error, p []byte) (int, error) {
	if err == nil {
		if o.onWritten != nil {
			o.onWritten(p)
		}
		return len(p), nil
	}
	if errors.Is(err, errOutputStopped) {
		o.markUndelivered()
	}
	return 0, errOutputStopped
}

// writeFailed records a failed underlying write: fatal, unless shutdown had already begun, when
// the frame was abandoned and counts as undelivered.
func (o *outputOwner) writeFailed() {
	select {
	case <-o.stop:
		o.markUndelivered()
	default:
		o.fail(ErrOutputFailed)
	}
}

// fail records err as the output's failure when it is the first, then shuts the output down and
// signals onFatal.
func (o *outputOwner) fail(err error) {
	o.mu.Lock()
	if o.fatal == nil {
		o.fatal = err
	}
	o.mu.Unlock()
	o.shutdown()
	if o.onFatal != nil {
		o.onFatal()
	}
}

func (o *outputOwner) markUndelivered() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.undelivered = true
}

// shutdown stops the output: no frame is accepted afterwards, and a Write waiting on a blocked
// underlying write returns. It may be called more than once.
func (o *outputOwner) shutdown() {
	o.stopOnce.Do(func() { close(o.stop) })
}

// Close is shutdown, for the SDK's transport, which closes its writer when the session ends.
func (o *outputOwner) Close() error {
	o.shutdown()
	return nil
}

// done is closed when the output goroutine has ended.
func (o *outputOwner) done() <-chan struct{} { return o.ownerDone }

// failure returns the output's fatal failure, if any, and whether any frame went undelivered
// because the output was shut down.
func (o *outputOwner) failure() (fatal error, undelivered bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.fatal, o.undelivered
}
