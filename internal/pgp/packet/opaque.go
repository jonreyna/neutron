package packet

// Opaque is a packet this package frames but doesn't interpret: SKESK,
// SED, Trust, User Attribute, and tags it doesn't know. A caller must
// reject an unknown tag below 40, which RFC 9580 marks critical.
type Opaque struct {
	// PacketTag is the packet's Packet Type ID.
	PacketTag Tag
	// Body is the packet body.
	Body []byte
}

// Tag returns the packet's PacketTag.
func (o *Opaque) Tag() Tag { return o.PacketTag }

// AppendBody appends the packet body to b.
func (o *Opaque) AppendBody(b []byte) ([]byte, error) { return append(b, o.Body...), nil }
