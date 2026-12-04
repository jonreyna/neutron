package dbus_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestMessageRoundTrip checks that every kind of message and value reads
// back as it was written, in the Go types the package documents.
func TestMessageRoundTrip(t *testing.T) {

	t.Parallel()

	secret := []any{dbus.ObjectPath("/org/freedesktop/secrets/session/s1"), []byte{1, 2}, []byte("secret"), "text/plain"}

	tests := []struct {
		name string
		m    dbus.Message
	}{
		{name: "call without a body", m: dbus.Message{Type: dbus.TypeMethodCall, Serial: 1, Path: "/", Member: "Hello", Destination: "org.freedesktop.DBus"}},
		{
			name: "every fixed type",
			m: dbus.Message{
				Type: dbus.TypeMethodReturn, Serial: 2, ReplySerial: 1, Signature: "ybnqiuxtd",
				Body: []any{byte(1), true, int16(-2), uint16(3), int32(-4), uint32(5), int64(-6), uint64(7), 8.5},
			},
		},
		{
			name: "text types",
			m: dbus.Message{
				Type: dbus.TypeMethodReturn, Serial: 3, ReplySerial: 1, Signature: "sog",
				Body: []any{"café", dbus.ObjectPath("/org/x"), dbus.Signature("a{sv}")},
			},
		},
		{
			name: "arrays",
			m: dbus.Message{
				Type: dbus.TypeMethodReturn, Serial: 4, ReplySerial: 1, Signature: "ayasaoas",
				Body: []any{[]byte{1, 2, 3}, []any{"a", "b"}, []any{dbus.ObjectPath("/a")}, []any(nil)},
			},
		},
		{
			name: "dictionaries and variants",
			m: dbus.Message{
				Type: dbus.TypeMethodCall, Serial: 5, Path: "/org/freedesktop/secrets/collection/login",
				Interface: "org.freedesktop.Secret.Collection", Member: "CreateItem", Signature: "a{sv}(oayays)b",
				Body: []any{
					map[any]any{
						"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant("s", "label"),
						"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant("a{ss}", map[any]any{"profile": "default"}),
					},
					secret, true,
				},
			},
		},
		{
			name: "dictionary of structs",
			m: dbus.Message{
				Type: dbus.TypeMethodReturn, Serial: 6, ReplySerial: 1, Signature: "a{o(oayays)}",
				Body: []any{map[any]any{dbus.ObjectPath("/item/1"): secret}},
			},
		},
		{
			name: "nested variant",
			m: dbus.Message{
				Type: dbus.TypeMethodReturn, Serial: 7, ReplySerial: 1, Signature: "v",
				Body: []any{dbus.MakeVariant("v", dbus.MakeVariant("ao", []any{dbus.ObjectPath("/")}))},
			},
		},
		{
			name: "error",
			m: dbus.Message{
				Type: dbus.TypeError, Serial: 8, ReplySerial: 3, ErrorName: "org.freedesktop.Secret.Error.NoSuchObject",
				Destination: ":1.5", Sender: ":1.2", Signature: "s", Body: []any{"no such item"},
			},
		},
		{
			name: "signal",
			m: dbus.Message{
				Type: dbus.TypeSignal, Serial: 9, Flags: dbus.FlagNoReplyExpected, Path: "/org/freedesktop/secrets/prompt/p1",
				Interface: "org.freedesktop.Secret.Prompt", Member: "Completed", Signature: "bv",
				Body: []any{false, dbus.MakeVariant("ao", []any{dbus.ObjectPath("/a")})},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := dbus.ReadMessage(bytes.NewReader(encode(t, &tc.m)))
			if err != nil {
				t.Fatalf("ReadMessage() error = %v", err)
			}

			if !reflect.DeepEqual(got, &tc.m) {
				t.Errorf("ReadMessage() = %#v, want %#v", got, &tc.m)
			}
		})
	}
}

// TestMessageAppendConvenienceTypes checks the Go types Append accepts
// beyond the ones ReadMessage returns, and what they read back as.
func TestMessageAppendConvenienceTypes(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		sig  dbus.Signature
		in   any
		want any
	}{
		{name: "string slice", sig: "as", in: []string{"a", "b"}, want: []any{"a", "b"}},
		{name: "object path slice", sig: "ao", in: []dbus.ObjectPath{"/a"}, want: []any{dbus.ObjectPath("/a")}},
		{name: "string map", sig: "a{ss}", in: map[string]string{"k": "v"}, want: map[any]any{"k": "v"}},
		{name: "variant map", sig: "a{sv}", in: map[string]dbus.Variant{"k": dbus.MakeVariant("u", uint32(1))}, want: map[any]any{"k": dbus.MakeVariant("u", uint32(1))}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			m := &dbus.Message{Type: dbus.TypeMethodReturn, Serial: 1, ReplySerial: 1, Signature: tc.sig, Body: []any{tc.in}}

			got, err := dbus.ReadMessage(bytes.NewReader(encode(t, m)))
			if err != nil {
				t.Fatalf("ReadMessage() error = %v", err)
			}

			if !reflect.DeepEqual(got.Body[0], tc.want) {
				t.Errorf("read back %#v, want %#v", got.Body[0], tc.want)
			}
		})
	}
}

// TestMessageAppendRejects checks that Append refuses values that don't
// match their signature, and signatures that aren't valid.
func TestMessageAppendRejects(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		sig  dbus.Signature
		body []any
		err  error
	}{
		{name: "wrong type", sig: "s", body: []any{1}, err: dbus.ErrTypeMismatch},
		{name: "too few values", sig: "ss", body: []any{"a"}, err: dbus.ErrTypeMismatch},
		{name: "invalid signature", sig: "a", body: []any{nil}, err: dbus.ErrBadSignature},
		{name: "string with a NUL", sig: "s", body: []any{"a\x00b"}, err: dbus.ErrTypeMismatch},
		{name: "string that isn't UTF-8", sig: "s", body: []any{"\xff"}, err: dbus.ErrTypeMismatch},
		{name: "invalid object path", sig: "o", body: []any{dbus.ObjectPath("relative")}, err: dbus.ErrTypeMismatch},
		{name: "variant of two types", sig: "v", body: []any{dbus.MakeVariant("ss", "a")}, err: dbus.ErrTypeMismatch},
		{name: "struct field count", sig: "(ss)", body: []any{[]any{"a"}}, err: dbus.ErrTypeMismatch},
		{name: "byte array of strings", sig: "ay", body: []any{[]string{"a"}}, err: dbus.ErrTypeMismatch},
		{name: "dictionary key type", sig: "a{ss}", body: []any{map[any]any{1: "a"}}, err: dbus.ErrTypeMismatch},
		{name: "signed as unsigned", sig: "u", body: []any{int32(1)}, err: dbus.ErrTypeMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			m := &dbus.Message{Type: dbus.TypeMethodReturn, Serial: 1, ReplySerial: 1, Signature: tc.sig, Body: tc.body}
			if _, err := m.Append(nil); !errors.Is(err, tc.err) {
				t.Errorf("Append() error = %v, want %v", err, tc.err)
			}
		})
	}
}

// TestReadMessageBigEndian checks a message written big-endian, as some
// peers send, against octets laid out by hand from the specification.
func TestReadMessageBigEndian(t *testing.T) {

	t.Parallel()

	data := []byte{
		'B', byte(dbus.TypeMethodReturn), 0, 1, 0, 0, 0, 4, 0, 0, 0, 9, 0, 0, 0, 21,
		// (5, <uint32 7>): the reply serial.
		5, 1, 'u', 0, 0, 0, 0, 7,
		// (8, <signature "u">): the body's signature.
		8, 1, 'g', 0, 1, 'u', 0, 0,
		// (10, <byte 1>): an unknown field, which is ignored.
		10, 1, 'y', 0, 1,
		// Padding to the body, then the body: uint32 42.
		0, 0, 0, 0, 0, 0, 42,
	}

	want := &dbus.Message{Type: dbus.TypeMethodReturn, Serial: 9, ReplySerial: 7, Signature: "u", Body: []any{uint32(42)}}

	got, err := dbus.ReadMessage(bytes.NewReader(data))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ReadMessage() = %#v, %v, want %#v", got, err, want)
	}
}

// TestReadMessageRejects checks that ReadMessage refuses messages that
// break the wire format or its limits.
func TestReadMessageRejects(t *testing.T) {

	t.Parallel()

	call := &dbus.Message{Type: dbus.TypeMethodCall, Serial: 1, Path: "/a", Member: "M", Signature: "s", Body: []any{"hi"}}

	tests := []struct {
		name string
		data func(t *testing.T) []byte
		err  error
	}{
		{name: "byte order", data: mutate(call, func(b []byte) []byte { b[0] = 'x'; return b }), err: dbus.ErrMalformed},
		{name: "protocol version", data: mutate(call, func(b []byte) []byte { b[3] = 2; return b }), err: dbus.ErrMalformed},
		{name: "zero serial", data: mutate(call, func(b []byte) []byte { clear(b[8:12]); return b }), err: dbus.ErrMalformed},
		{name: "invalid type", data: mutate(call, func(b []byte) []byte { b[1] = 0; return b }), err: dbus.ErrMalformed},
		{name: "over the size limit", data: mutate(call, func(b []byte) []byte { binary.LittleEndian.PutUint32(b[4:], 1<<30); return b }), err: dbus.ErrTooLarge},
		{name: "truncated", data: mutate(call, func(b []byte) []byte { return b[:len(b)-1] }), err: io.ErrUnexpectedEOF},
		{name: "string that isn't UTF-8", data: mutate(call, func(b []byte) []byte { b[bytes.Index(b, []byte("hi\x00"))] = 0xff; return b }), err: dbus.ErrMalformed},
		{name: "string with a NUL", data: mutate(call, func(b []byte) []byte { b[bytes.Index(b, []byte("hi\x00"))] = 0; return b }), err: dbus.ErrMalformed},
		{name: "octets after the body", data: mutate(call, growBody), err: dbus.ErrMalformed},
		{name: "nonzero padding", data: mutate(call, func(b []byte) []byte { b[len(b)-8-1] = 1; return b }), err: dbus.ErrMalformed},
		{name: "call without a member", data: encoded(&dbus.Message{Type: dbus.TypeMethodCall, Serial: 1, Path: "/a"}), err: dbus.ErrMalformed},
		{name: "signal without an interface", data: encoded(&dbus.Message{Type: dbus.TypeSignal, Serial: 1, Path: "/a", Member: "S"}), err: dbus.ErrMalformed},
		{name: "reply without a reply serial", data: encoded(&dbus.Message{Type: dbus.TypeMethodReturn, Serial: 1}), err: dbus.ErrMalformed},
		{name: "error without a name", data: encoded(&dbus.Message{Type: dbus.TypeError, Serial: 1, ReplySerial: 1}), err: dbus.ErrMalformed},
		{name: "boolean other than 0 or 1", data: encodedBody("b", true, func(b []byte) []byte { b[len(b)-4] = 2; return b }), err: dbus.ErrMalformed},
		{name: "variants nested too deep", data: encodedBody("v", nestedVariant(65), nil), err: dbus.ErrTooLarge},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := dbus.ReadMessage(bytes.NewReader(tc.data(t))); !errors.Is(err, tc.err) {
				t.Errorf("ReadMessage() error = %v, want %v", err, tc.err)
			}
		})
	}
}

// encode returns m's wire encoding, failing the test if it has none.
func encode(t *testing.T, m *dbus.Message) []byte {

	t.Helper()

	data, err := m.Append(nil)
	if err != nil {
		t.Fatalf("Append() error = %v", err)
	}

	return data
}

// encoded returns a test input that is m's encoding.
func encoded(m *dbus.Message) func(t *testing.T) []byte {
	return func(t *testing.T) []byte { t.Helper(); return encode(t, m) }
}

// mutate returns a test input that is m's encoding changed by f.
func mutate(m *dbus.Message, f func([]byte) []byte) func(t *testing.T) []byte {
	return func(t *testing.T) []byte { t.Helper(); return f(encode(t, m)) }
}

// encodedBody returns a test input that is a method return carrying v as
// sig, changed by f if f isn't nil.
func encodedBody(sig dbus.Signature, v any, f func([]byte) []byte) func(t *testing.T) []byte {

	return func(t *testing.T) []byte {

		t.Helper()

		data := encode(t, &dbus.Message{Type: dbus.TypeMethodReturn, Serial: 1, ReplySerial: 1, Signature: sig, Body: []any{v}})
		if f != nil {
			data = f(data)
		}

		return data
	}
}

// growBody adds four zero octets to an encoded message's body and to its
// declared length.
func growBody(b []byte) []byte {

	binary.LittleEndian.PutUint32(b[4:], binary.LittleEndian.Uint32(b[4:])+4)

	return append(b, 0, 0, 0, 0)
}

// nestedVariant returns a byte inside depth variants.
func nestedVariant(depth int) dbus.Variant {

	v := dbus.MakeVariant("y", byte(1))
	for range depth - 1 {
		v = dbus.MakeVariant("v", v)
	}

	return v
}
