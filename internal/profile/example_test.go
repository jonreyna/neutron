package profile_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/profile"
)

// ExampleNew shows where a profile keeps its session when XDG_STATE_HOME
// isn't set.
func ExampleNew() {

	env := map[string]string{"HOME": "/home/alice"}

	p, err := profile.New("workspace", func(key string) string { return env[key] })
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(p.SessionPath())
	// Output: /home/alice/.local/state/neutron/workspace/session.json
}
