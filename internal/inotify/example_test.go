package inotify_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/inotify"
)

// ExampleEvent demonstrates checking directory and overflow flags on Event.
func ExampleEvent() {

	ev := inotify.Event{Mask: inotify.MaskCreate | inotify.MaskIsDir, Name: "docs"}
	fmt.Println(ev.Name, ev.IsDir(), ev.IsOverflow())
	// Output:
	// docs true false
}
