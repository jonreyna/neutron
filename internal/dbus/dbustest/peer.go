package dbustest

import (
	"fmt"
	"net"
	"sync"
)

// peer is one client connection to the fake bus.
type peer struct {
	conn net.Conn
	// name is the unique bus name the bus gave the connection.
	name string
	// writeMu keeps whole messages from interleaving.
	writeMu sync.Mutex
}

// write sends one encoded message.
func (p *peer) write(data []byte) error {

	p.writeMu.Lock()
	defer p.writeMu.Unlock()

	if _, err := p.conn.Write(data); err != nil {
		return fmt.Errorf("write to %s: %w", p.name, err)
	}

	return nil
}
