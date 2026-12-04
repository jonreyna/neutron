package dbus

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Message is one D-Bus message: a method call, a method return, an error
// or a signal.
type Message struct {
	// Type is the kind of message.
	Type MessageType
	// Flags holds header flags such as [FlagNoReplyExpected].
	Flags byte
	// Serial is the sender's number for this message, never zero.
	Serial uint32
	// Path is the object a call is made on or a signal comes from.
	Path ObjectPath
	// Interface is the interface of the method or signal.
	Interface string
	// Member is the method or signal name.
	Member string
	// ErrorName is the name of the error an error reply reports.
	ErrorName string
	// ReplySerial is the serial of the call a reply or error answers.
	ReplySerial uint32
	// Destination is the bus name the message is sent to.
	Destination string
	// Sender is the unique bus name of the sender, set by the bus.
	Sender string
	// Signature is the type signature of Body.
	Signature Signature
	// Body holds one value per complete type in Signature.
	Body []any
}

const (
	// maxMessageLen is the longest message the specification allows.
	maxMessageLen = 128 << 20
	// fixedHeaderLen is the length of the header before its fields.
	fixedHeaderLen = 16
	// bodyLenOffset is where the body's length sits in the fixed header.
	bodyLenOffset = 4
	// serialOffset is where the serial sits in the fixed header.
	serialOffset = 8
	// fieldsLenOffset is where the header fields' array length sits, the
	// last thing in the fixed header.
	fieldsLenOffset = 12
	// protocolVersion is the only major protocol version.
	protocolVersion = 1
)

// The header field codes.
const (
	fieldPath        byte = 1
	fieldInterface   byte = 2
	fieldMember      byte = 3
	fieldErrorName   byte = 4
	fieldReplySerial byte = 5
	fieldDestination byte = 6
	fieldSender      byte = 7
	fieldSignature   byte = 8
	fieldUnixFDs     byte = 9
)

// Append appends m's wire encoding, in little-endian order, to b.
func (m *Message) Append(b []byte) ([]byte, error) {

	body := encodeState{}

	types, err := m.Signature.Types()
	if err != nil {
		return nil, err
	}

	if len(types) != len(m.Body) {
		return nil, fmt.Errorf("%w: signature %q given %d values", ErrTypeMismatch, m.Signature, len(m.Body))
	}

	for i, t := range types {
		if err := body.value(t, m.Body[i]); err != nil {
			return nil, err
		}
	}

	if len(body.buf) > maxMessageLen {
		return nil, fmt.Errorf("%w: body of %d bytes", ErrTooLarge, len(body.buf))
	}

	head := encodeState{buf: []byte{'l', byte(m.Type), m.Flags, protocolVersion}}
	head.buf = binary.LittleEndian.AppendUint32(head.buf, uint32(len(body.buf))) //nolint:gosec // G115: checked above
	head.buf = binary.LittleEndian.AppendUint32(head.buf, m.Serial)

	if err := head.value("a(yv)", m.headerFields()); err != nil {
		return nil, err
	}

	head.align(align64)

	if len(head.buf)+len(body.buf) > maxMessageLen {
		return nil, fmt.Errorf("%w: message of %d bytes", ErrTooLarge, len(head.buf)+len(body.buf))
	}

	return append(append(b, head.buf...), body.buf...), nil
}

// headerFields returns m's header fields as a(yv) values, leaving out the
// ones that are empty.
func (m *Message) headerFields() []any {

	var fields []any

	add := func(code byte, sig Signature, v any) {
		fields = append(fields, []any{code, MakeVariant(sig, v)})
	}

	if m.Path != "" {
		add(fieldPath, "o", m.Path)
	}

	for _, f := range []struct {
		code byte
		v    string
	}{
		{fieldInterface, m.Interface}, {fieldMember, m.Member}, {fieldErrorName, m.ErrorName},
		{fieldDestination, m.Destination}, {fieldSender, m.Sender},
	} {
		if f.v != "" {
			add(f.code, "s", f.v)
		}
	}

	if m.ReplySerial != 0 {
		add(fieldReplySerial, "u", m.ReplySerial)
	}

	if m.Signature != "" {
		add(fieldSignature, "g", m.Signature)
	}

	return fields
}

// ReadMessage reads one message from r. It reads exactly the message's
// octets, so r can be read again for the next one.
func ReadMessage(r io.Reader) (*Message, error) {

	fixed := make([]byte, fixedHeaderLen)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, fmt.Errorf("read message header: %w", err)
	}

	order, err := byteOrder(fixed[0])
	if err != nil {
		return nil, err
	}

	if fixed[3] != protocolVersion {
		return nil, fmt.Errorf("%w: protocol version %d", ErrMalformed, fixed[3])
	}

	bodyLen := int64(order.Uint32(fixed[bodyLenOffset:]))
	headLen := fixedHeaderLen + int64(order.Uint32(fixed[fieldsLenOffset:]))
	bodyStart := (headLen + align64 - 1) / align64 * align64

	if bodyStart+bodyLen > maxMessageLen {
		return nil, fmt.Errorf("%w: message of %d bytes", ErrTooLarge, bodyStart+bodyLen)
	}

	// Read the rest through a limit rather than into a buffer of the
	// declared size, so a length that lies costs only what arrives.
	rest, err := io.ReadAll(io.LimitReader(r, bodyStart+bodyLen-fixedHeaderLen))
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}

	if int64(len(rest)) != bodyStart+bodyLen-fixedHeaderLen {
		return nil, fmt.Errorf("read message: %w", io.ErrUnexpectedEOF)
	}

	buf := make([]byte, 0, fixedHeaderLen+len(rest))
	buf = append(append(buf, fixed...), rest...)

	return parseMessage(buf, order, int(headLen), int(bodyStart))
}

// parseMessage decodes a whole message held in buf, whose header fields
// end at headLen and whose body starts at bodyStart.
func parseMessage(buf []byte, order binary.ByteOrder, headLen, bodyStart int) (*Message, error) {

	m := &Message{Type: MessageType(buf[1]), Flags: buf[2], Serial: order.Uint32(buf[serialOffset:])}

	head := decodeState{data: buf[:headLen], pos: fieldsLenOffset, order: order}

	fields, err := head.value("a(yv)")
	if err != nil {
		return nil, fmt.Errorf("header fields: %w", err)
	}

	if head.pos != headLen || !allZero(buf[headLen:bodyStart]) {
		return nil, fmt.Errorf("%w: header fields length or padding", ErrMalformed)
	}

	if err := m.setFields(fields); err != nil {
		return nil, err
	}

	if err := m.parseBody(buf[bodyStart:], order); err != nil {
		return nil, err
	}

	return m, nil
}

// setFields stores the decoded a(yv) header fields in m and checks that
// the ones m's type requires are there.
func (m *Message) setFields(fields any) error {

	specs := headerFieldSpecs()

	var present uint32

	list, ok := fields.([]any)
	if !ok {
		return fmt.Errorf("%w: header fields", ErrMalformed)
	}

	for _, f := range list {
		code, v, ok := headerField(f)
		if !ok {
			return fmt.Errorf("%w: header field", ErrMalformed)
		}

		spec, known := specs[code]
		if !known {
			continue
		}

		if v.Signature != spec.signature || !spec.set(m, v.Value) {
			return fmt.Errorf("%w: header field %d", ErrMalformed, code)
		}

		present |= 1 << code
	}

	if need := requiredFields(m.Type); present&need != need || m.Serial == 0 || m.Type == TypeInvalid {
		return fmt.Errorf("%w: message type %d without its required header fields", ErrMalformed, m.Type)
	}

	return nil
}

// headerField returns the code and value of f, one decoded (yv) header
// field.
func headerField(f any) (byte, Variant, bool) {

	pair, ok := f.([]any)
	if !ok || len(pair) != 2 {
		return 0, Variant{}, false
	}

	code, okCode := pair[0].(byte)
	v, okValue := pair[1].(Variant)

	return code, v, okCode && okValue
}

// requiredFields returns the header fields a message of type t must have,
// as a bit per field code. Unknown types require none, so they can be
// read and ignored; [TypeInvalid] is refused elsewhere.
func requiredFields(t MessageType) uint32 {

	switch t {
	case TypeMethodCall:
		return 1<<fieldPath | 1<<fieldMember
	case TypeMethodReturn:
		return 1 << fieldReplySerial
	case TypeError:
		return 1<<fieldErrorName | 1<<fieldReplySerial
	case TypeSignal:
		return 1<<fieldPath | 1<<fieldInterface | 1<<fieldMember
	case TypeInvalid:
		return 0
	default:
		return 0
	}
}

// parseBody decodes body as m.Signature.
func (m *Message) parseBody(body []byte, order binary.ByteOrder) error {

	types, err := m.Signature.Types()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	d := decodeState{data: body, order: order}

	for _, t := range types {
		v, err := d.value(t)
		if err != nil {
			return fmt.Errorf("body: %w", err)
		}

		m.Body = append(m.Body, v)
	}

	if d.pos != len(body) {
		return fmt.Errorf("%w: %d octets after the body", ErrMalformed, len(body)-d.pos)
	}

	return nil
}

// byteOrder returns the byte order named by a message's first octet.
func byteOrder(b byte) (binary.ByteOrder, error) {

	switch b {
	case 'l':
		return binary.LittleEndian, nil
	case 'B':
		return binary.BigEndian, nil
	default:
		return nil, fmt.Errorf("%w: byte order %q", ErrMalformed, b)
	}
}

// allZero reports whether every octet of b is zero.
func allZero(b []byte) bool {

	for _, c := range b {
		if c != 0 {
			return false
		}
	}

	return true
}
