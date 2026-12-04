package dbustest

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// Bus is a fake message bus listening for connections.
type Bus struct {
	// Address is the bus address to give [dbus.Dial].
	Address string

	ln      net.Listener
	handler HandlerFunc
	wg      sync.WaitGroup

	mu     sync.Mutex
	serial uint32
	peers  []*peer
}

const (
	// busName is the bus's own name, which Hello and AddMatch go to.
	busName = "org.freedesktop.DBus"
	// errUnknownMethod is the error name for a call nobody answers.
	errUnknownMethod = "org.freedesktop.DBus.Error.UnknownMethod"
	// guid is the server GUID the bus sends after authentication.
	guid = "0123456789abcdef0123456789abcdef"
)

// New starts a fake bus that answers calls with handler, which may be nil
// to answer every call with UnknownMethod. The bus closes when tb ends.
func New(tb testing.TB, handler HandlerFunc) *Bus {

	tb.Helper()

	name := "neutron-dbustest-" + rand.Text()

	var lc net.ListenConfig

	ln, err := lc.Listen(tb.Context(), "unix", "@"+name)
	if err != nil {
		tb.Fatalf("listen for the fake bus: %v", err)
	}

	b := &Bus{Address: "unix:abstract=" + name, ln: ln, handler: handler}

	b.wg.Go(b.accept)
	tb.Cleanup(b.close)

	return b
}

// Emit sends m to every connection as a signal, numbering it and marking
// it as sent by the bus. m needs Path, Interface and Member.
func (b *Bus) Emit(m *dbus.Message) error {

	signal := *m
	signal.Type = dbus.TypeSignal
	signal.Serial = b.nextSerial()

	if signal.Sender == "" {
		signal.Sender = busName
	}

	data, err := signal.Append(nil)
	if err != nil {
		return fmt.Errorf("encode signal %s: %w", signal.Member, err)
	}

	b.mu.Lock()
	peers := append([]*peer(nil), b.peers...)
	b.mu.Unlock()

	var errs []error

	for _, p := range peers {
		errs = append(errs, p.write(data))
	}

	return errors.Join(errs...)
}

// accept serves every connection until the listener closes.
func (b *Bus) accept() {

	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}

		b.mu.Lock()
		p := &peer{conn: conn, name: ":1." + strconv.Itoa(len(b.peers)+1)}
		b.peers = append(b.peers, p)
		b.mu.Unlock()

		b.wg.Go(func() { b.serve(p) })
	}
}

// serve authenticates one connection and answers its calls until it
// closes.
func (b *Bus) serve(p *peer) {

	r := bufio.NewReader(p.conn)

	if err := handshake(p.conn, r); err != nil {
		closeQuietly(p.conn)

		return
	}

	for {
		m, err := dbus.ReadMessage(r)
		if err != nil {
			closeQuietly(p.conn)

			return
		}

		if m.Type != dbus.TypeMethodCall || m.Flags&dbus.FlagNoReplyExpected != 0 {
			continue
		}

		reply := b.answer(p, m).message(m, p.name)
		reply.Serial = b.nextSerial()

		data, err := reply.Append(nil)
		if err != nil {
			failed := ErrorReply(errUnknownMethod, err.Error()).message(m, p.name)
			data, _ = failed.Append(nil) //nolint:errcheck // a string body always encodes
		}

		if p.write(data) != nil {
			return
		}
	}
}

// answer returns the reply to call: the bus's own for the bus's methods,
// and the handler's for everything else.
func (b *Bus) answer(p *peer, call *dbus.Message) Reply {

	if call.Destination != busName {
		if b.handler == nil {
			return ErrorReply(errUnknownMethod, "no handler")
		}

		return b.handler(call)
	}

	switch call.Member {
	case "Hello":
		return Reply{Signature: "s", Body: []any{p.name}}
	case "AddMatch", "RemoveMatch":
		return Reply{}
	default:
		return ErrorReply(errUnknownMethod, call.Member)
	}
}

// nextSerial returns the serial for the next message the bus sends.
func (b *Bus) nextSerial() uint32 {

	b.mu.Lock()
	defer b.mu.Unlock()

	b.serial++

	return b.serial
}

// close stops listening, closes every connection, and waits for their
// goroutines.
func (b *Bus) close() {

	closeQuietly(b.ln)

	b.mu.Lock()
	for _, p := range b.peers {
		closeQuietly(p.conn)
	}
	b.mu.Unlock()

	b.wg.Wait()
}

// handshake runs the server side of SASL EXTERNAL: it takes the NUL octet
// and the AUTH line, agrees, and waits for BEGIN.
func handshake(w io.Writer, r *bufio.Reader) error {

	if c, err := r.ReadByte(); err != nil || c != 0 {
		return fmt.Errorf("read the leading NUL: %w", err)
	}

	line, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read auth: %w", err)
	}

	if !strings.HasPrefix(line, "AUTH EXTERNAL ") {
		_, writeErr := io.WriteString(w, "REJECTED EXTERNAL\r\n")

		return errors.Join(errAuthNotExternal, writeErr)
	}

	if _, writeErr := io.WriteString(w, "OK "+guid+"\r\n"); writeErr != nil {
		return fmt.Errorf("send ok: %w", writeErr)
	}

	if line, err = r.ReadString('\n'); err != nil || line != "BEGIN\r\n" {
		return fmt.Errorf("read begin %q: %w", line, err)
	}

	return nil
}

// closeQuietly closes c, whose error the fake bus has no one to report to.
func closeQuietly(c io.Closer) {
	//nolint:errcheck,gosec // G104: a closing test bus has no one to report to
	c.Close()
}
