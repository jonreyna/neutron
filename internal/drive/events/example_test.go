package events_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/drive/events"
)

// ExampleCursor prints an opaque Drive event cursor.
func ExampleCursor() {

	c := events.Cursor("ev-42")
	fmt.Println(c)
	// Output:
	// ev-42
}
