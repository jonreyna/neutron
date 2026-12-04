// Package keyring keeps small secrets in the freedesktop Secret Service,
// the OS secret store that GNOME Keyring, KWallet and KeePassXC provide on
// Linux desktops, over the session bus. neutron keeps each profile's
// Proton session there.
//
// [New] returns a [Store]; [Store.Save], [Store.Load] and [Store.Delete]
// each connect to the session bus, do their work, and disconnect, so a
// Store holds no connection between calls and is safe for concurrent use.
// Each secret is an item in the default collection (the login keyring),
// found by the attributes xdg:schema=dev.jonreyna.neutron.Session and
// profile=<name>, so tools such as Seahorse show it as "neutron session
// for profile <name>".
//
// Secrets cross the bus encrypted. The client and the service agree on a
// key with the dh-ietf1024-sha256-aes128-cbc-pkcs7 algorithm: Diffie-
// Hellman in the 1024-bit group from RFC 2409, then HKDF-SHA256 down to
// an AES-128 key, used in CBC mode with PKCS #7 padding. The plain
// algorithm, which sends secrets in the clear, is never used.
//
// A locked collection or item is unlocked through the service's prompt,
// which may ask the user for their keyring password. The calls wait for
// it until their context ends, or for 2 minutes when the context has no
// deadline. Errors tell the cases apart: [ErrUnavailable] when there's no
// session bus or no Secret Service, [ErrNoDefaultCollection],
// [ErrNotFound] and [ErrDismissed].
package keyring
