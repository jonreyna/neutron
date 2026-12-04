package dbus

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// Conn is a connection to a message bus.
type Conn struct {
	nc      net.Conn
	r       *bufio.Reader
	writeMu sync.Mutex

	mu      sync.Mutex
	serial  uint32
	pending map[uint32]chan *Message
	signals []*Message
	wake    chan struct{}
	done    chan struct{}
	err     error

	name string
}

const (
	// busName is the bus's own well-known name.
	busName = "org.freedesktop.DBus"
	// busPath is the object path of the bus itself.
	busPath = ObjectPath("/org/freedesktop/DBus")
	// busInterface is the interface of the bus's own methods.
	busInterface = "org.freedesktop.DBus"
	// maxQueuedSignals bounds the signals kept for [Conn.WaitSignal]; the
	// oldest are dropped first.
	maxQueuedSignals = 256
	// authTimeout bounds the SASL exchange when ctx has no deadline.
	authTimeout = 10 * time.Second
)

// Dial connects to the bus at address, authenticates as the current Unix
// user, and says Hello.
func Dial(ctx context.Context, address string) (*Conn, error) {

	names, err := socketNames(address)
	if err != nil {
		return nil, err
	}

	var nc net.Conn

	for _, name := range names {
		var d net.Dialer
		if nc, err = d.DialContext(ctx, "unix", name); err == nil {
			break
		}
	}

	if err != nil {
		return nil, fmt.Errorf("connect to bus: %w", err)
	}

	c := &Conn{
		nc: nc, r: bufio.NewReader(nc),
		pending: map[uint32]chan *Message{}, wake: make(chan struct{}), done: make(chan struct{}),
	}

	if err := c.start(ctx); err != nil {
		closeQuietly(nc)

		return nil, err
	}

	return c, nil
}

// UniqueName returns the unique bus name the bus gave this connection,
// such as ":1.42".
func (c *Conn) UniqueName() string { return c.name }

// Call sends a method call and waits for its reply, returning the reply's
// body. An error reply is returned as an [*Error].
func (c *Conn) Call(ctx context.Context, call *Call) ([]any, error) {

	m := &Message{
		Type: TypeMethodCall, Path: call.Path, Interface: call.Interface, Member: call.Member,
		Destination: call.Destination, Signature: call.Signature, Body: call.Args,
	}

	reply, serial, err := c.send(m)
	if err != nil {
		return nil, err
	}

	select {
	case r, ok := <-reply:
		if !ok {
			return nil, c.closedErr()
		}

		return replyBody(r)
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, serial)
		c.mu.Unlock()

		return nil, fmt.Errorf("call %s.%s: %w", call.Interface, call.Member, ctx.Err())
	}
}

// AddMatch asks the bus to route the signals that rule matches to this
// connection, such as "type='signal',path='/x',member='Completed'".
func (c *Conn) AddMatch(ctx context.Context, rule string) error {

	_, err := c.Call(ctx, &Call{
		Destination: busName, Path: busPath, Interface: busInterface, Member: "AddMatch",
		Signature: "s", Args: []any{rule},
	})

	return err
}

// WaitSignal returns the first signal received, before or after the call,
// for which match returns true, removing it from the queue.
func (c *Conn) WaitSignal(ctx context.Context, match func(*Message) bool) (*Message, error) {

	for {
		c.mu.Lock()
		if i := slices.IndexFunc(c.signals, match); i >= 0 {
			m := c.signals[i]
			c.signals = slices.Delete(c.signals, i, i+1)
			c.mu.Unlock()

			return m, nil
		}

		wake := c.wake
		c.mu.Unlock()

		select {
		case <-wake:
		case <-c.done:
			return nil, c.closedErr()
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for signal: %w", ctx.Err())
		}
	}
}

// Close closes the connection. Calls and waits in progress return
// [ErrClosed].
func (c *Conn) Close() error {

	err := c.nc.Close()
	<-c.done

	if err != nil {
		return fmt.Errorf("close bus connection: %w", err)
	}

	return nil
}

// start authenticates, starts the reader, and says Hello.
func (c *Conn) start(ctx context.Context) error {

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(authTimeout)
	}

	if err := c.nc.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set auth deadline: %w", err)
	}

	if err := authenticate(c.nc, c.r, os.Getuid()); err != nil {
		return err
	}

	if err := c.nc.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear auth deadline: %w", err)
	}

	go c.readLoop()

	body, err := c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busInterface, Member: "Hello"})
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}

	if name, ok := firstString(body); ok {
		c.name = name
	}

	return nil
}

// send numbers m, registers a channel for its reply, and writes it.
func (c *Conn) send(m *Message) (chan *Message, uint32, error) {

	reply := make(chan *Message, 1)

	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()

		return nil, 0, c.closedErr()
	}

	c.serial++
	m.Serial = c.serial
	c.pending[m.Serial] = reply
	c.mu.Unlock()

	data, err := m.Append(nil)
	if err == nil {
		c.writeMu.Lock()
		_, err = c.nc.Write(data)
		c.writeMu.Unlock()
	}

	if err != nil {
		c.mu.Lock()
		delete(c.pending, m.Serial)
		c.mu.Unlock()

		return nil, 0, fmt.Errorf("send %s.%s: %w", m.Interface, m.Member, err)
	}

	return reply, m.Serial, nil
}

// readLoop reads every message until the connection fails or closes,
// handing replies to their callers and queuing signals.
func (c *Conn) readLoop() {

	for {
		m, err := ReadMessage(c.r)
		if err != nil {
			c.fail(err)

			return
		}

		c.dispatch(m)
	}
}

// dispatch hands one received message to whoever waits for it.
func (c *Conn) dispatch(m *Message) {

	c.mu.Lock()
	defer c.mu.Unlock()

	switch m.Type {
	case TypeMethodReturn, TypeError:
		if ch, ok := c.pending[m.ReplySerial]; ok {
			delete(c.pending, m.ReplySerial)
			ch <- m
		}
	case TypeSignal:
		if len(c.signals) == maxQueuedSignals {
			c.signals = slices.Delete(c.signals, 0, 1)
		}

		c.signals = append(c.signals, m)
		close(c.wake)
		c.wake = make(chan struct{})
	case TypeMethodCall, TypeInvalid:
	default:
	}
}

// fail records why the connection ended and releases every waiter.
func (c *Conn) fail(err error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	c.err = err

	for serial, ch := range c.pending {
		close(ch)
		delete(c.pending, serial)
	}

	close(c.done)
}

// closedErr returns [ErrClosed] wrapping why the connection ended.
func (c *Conn) closedErr() error {

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.err == nil || errors.Is(c.err, net.ErrClosed) {
		return ErrClosed
	}

	return fmt.Errorf("%w: %w", ErrClosed, c.err)
}

// replyBody returns a reply's body, or its error as an [*Error].
func replyBody(m *Message) ([]any, error) {

	if m.Type != TypeError {
		return m.Body, nil
	}

	e := &Error{Name: m.ErrorName}
	if s, ok := firstString(m.Body); ok {
		e.Message = s
	}

	return nil, e
}

// firstString returns body's first value if it's a string.
func firstString(body []any) (string, bool) {

	if len(body) == 0 {
		return "", false
	}

	s, ok := body[0].(string)

	return s, ok
}

// closeQuietly closes a connection that failed to start.
func closeQuietly(nc net.Conn) {
	//nolint:errcheck,gosec // G104: the start error is the one worth reporting
	nc.Close()
}
