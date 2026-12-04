package dbus_test

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// FuzzReadMessage checks that ReadMessage never panics on any input, and
// that whatever it accepts writes back out in a form that reads back to
// the same encoding.
func FuzzReadMessage(f *testing.F) {

	for _, m := range []*dbus.Message{
		{Type: dbus.TypeMethodCall, Serial: 1, Path: "/", Member: "Hello", Destination: "org.freedesktop.DBus"},
		{Type: dbus.TypeMethodReturn, Serial: 2, ReplySerial: 1, Signature: "a{sv}(oayays)", Body: []any{
			map[any]any{"k": dbus.MakeVariant("ao", []any{dbus.ObjectPath("/a")})},
			[]any{dbus.ObjectPath("/s"), []byte{1}, []byte("x"), "text/plain"},
		}},
		{Type: dbus.TypeSignal, Serial: 3, Path: "/p", Interface: "i.f", Member: "Completed", Signature: "bv", Body: []any{true, dbus.MakeVariant("d", 1.5)}},
		{Type: dbus.TypeError, Serial: 4, ReplySerial: 2, ErrorName: "e.r", Signature: "s", Body: []any{"no"}},
	} {
		data, err := m.Append(nil)
		if err != nil {
			f.Fatalf("Append() error = %v", err)
		}

		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {

		m, err := dbus.ReadMessage(bytes.NewReader(data))
		if err != nil {
			return
		}

		once, err := m.Append(nil)
		if err != nil {
			t.Fatalf("Append() of an accepted message error = %v", err)
		}

		again, err := dbus.ReadMessage(bytes.NewReader(once))
		if err != nil {
			t.Fatalf("ReadMessage() of a re-encoded message error = %v", err)
		}

		twice, err := again.Append(nil)
		if err != nil || !bytes.Equal(once, twice) {
			t.Fatalf("re-encoding changed:\n%x\n%x (%v)", once, twice, err)
		}
	})
}
