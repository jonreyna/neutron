package packet

// UserID is a User ID packet (RFC 9580 §5.11).
type UserID struct {
	// ID is the User ID, by convention UTF-8 such as
	// "Name <name@example.com>".
	ID string
}

// Tag returns [TagUserID].
func (*UserID) Tag() Tag { return TagUserID }

// AppendBody appends the packet body to b.
func (u *UserID) AppendBody(b []byte) ([]byte, error) { return append(b, u.ID...), nil }
