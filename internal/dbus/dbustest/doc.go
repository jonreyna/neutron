// Package dbustest is a fake message bus for testing code that talks
// D-Bus, such as a Secret Service client, without a real bus or service.
//
// [New] listens on a Unix socket with an abstract name, so nothing is left
// on disk, and returns a [Bus] whose Address goes to [dbus.Dial]. The bus
// answers the bus's own Hello, AddMatch and RemoveMatch, and hands every
// other method call to a [HandlerFunc], whose [Reply] it sends back.
// [Bus.Emit] sends a signal to every connection; match rules are accepted
// but not applied, so a client sees every signal and must filter them, as
// it should with a real bus anyway.
//
// The bus closes when the test that made it ends.
package dbustest
