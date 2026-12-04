package dbus_test

import (
	"bytes"
	"fmt"

	"github.com/jonreyna/neutron/internal/dbus"
)

// ExampleReadMessage writes a Secret Service prompt's Completed signal in
// the wire format and reads it back.
func ExampleReadMessage() {

	signal := &dbus.Message{
		Type: dbus.TypeSignal, Serial: 1, Path: "/org/freedesktop/secrets/prompt/p1",
		Interface: "org.freedesktop.Secret.Prompt", Member: "Completed", Signature: "bv",
		Body: []any{false, dbus.MakeVariant("o", dbus.ObjectPath("/org/freedesktop/secrets/collection/login"))},
	}

	data, err := signal.Append(nil)
	if err != nil {
		fmt.Println(err)

		return
	}

	m, err := dbus.ReadMessage(bytes.NewReader(data))
	if err != nil {
		fmt.Println(err)

		return
	}

	result, ok := m.Body[1].(dbus.Variant)
	if !ok {
		fmt.Println("the second value isn't a variant")

		return
	}

	fmt.Println(m.Interface+"."+m.Member, "dismissed:", m.Body[0], "result:", result.Value)
	// Output: org.freedesktop.Secret.Prompt.Completed dismissed: false result: /org/freedesktop/secrets/collection/login
}
