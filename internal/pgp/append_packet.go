package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// appendPacket appends p's wire form to b.
func appendPacket(b []byte, p packet.Interface) ([]byte, error) {

	b, err := packet.Append(b, p)
	if err != nil {
		return nil, fmt.Errorf("write %s packet: %w", p.Tag(), err)
	}

	return b, nil
}
