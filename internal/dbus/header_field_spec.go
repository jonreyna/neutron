package dbus

// headerFieldSpec describes one known header field: its type and how to
// store its value in a [Message].
type headerFieldSpec struct {
	// signature is the type the field's variant must hold.
	signature Signature
	// set stores v in m, and reports false if v isn't a value it accepts.
	set func(m *Message, v any) bool
}

// headerFieldSpecs returns the specs of the header fields this package
// reads, by field code. Unknown codes are ignored, as the specification
// requires.
func headerFieldSpecs() map[byte]headerFieldSpec {

	str := func(field func(m *Message) *string) headerFieldSpec {
		return headerFieldSpec{signature: "s", set: func(m *Message, v any) bool {
			s, ok := v.(string)
			*field(m) = s

			return ok && s != ""
		}}
	}

	return map[byte]headerFieldSpec{
		fieldPath: {signature: "o", set: func(m *Message, v any) bool {
			p, ok := v.(ObjectPath)
			m.Path = p

			return ok
		}},
		fieldInterface:   str(func(m *Message) *string { return &m.Interface }),
		fieldMember:      str(func(m *Message) *string { return &m.Member }),
		fieldErrorName:   str(func(m *Message) *string { return &m.ErrorName }),
		fieldDestination: str(func(m *Message) *string { return &m.Destination }),
		fieldSender:      str(func(m *Message) *string { return &m.Sender }),
		fieldReplySerial: {signature: "u", set: func(m *Message, v any) bool {
			n, ok := v.(uint32)
			m.ReplySerial = n

			return ok && n != 0
		}},
		fieldSignature: {signature: "g", set: func(m *Message, v any) bool {
			g, ok := v.(Signature)
			m.Signature = g

			return ok
		}},
		fieldUnixFDs: {signature: "u", set: func(_ *Message, v any) bool {
			n, ok := v.(uint32)

			return ok && n == 0
		}},
	}
}
