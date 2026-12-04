package keyring

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/jonreyna/neutron/internal/dbus"
)

// client is one connection to the Secret Service, with an open session.
type client struct {
	conn    *dbus.Conn
	session *secretSession
}

const (
	// serviceName is the Secret Service's bus name.
	serviceName = "org.freedesktop.secrets"
	// servicePath is the Secret Service's own object.
	servicePath = dbus.ObjectPath("/org/freedesktop/secrets")
	// serviceInterface is the interface of the service's own methods.
	serviceInterface = "org.freedesktop.Secret.Service"
	// collectionInterface is the interface of a collection's methods.
	collectionInterface = "org.freedesktop.Secret.Collection"
	// itemInterface is the interface of an item's methods.
	itemInterface = "org.freedesktop.Secret.Item"
	// promptInterface is the interface of a prompt's method and signal.
	promptInterface = "org.freedesktop.Secret.Prompt"
	// labelProperty names an item's label in CreateItem.
	labelProperty = "org.freedesktop.Secret.Item.Label"
	// attributesProperty names an item's lookup attributes in CreateItem.
	attributesProperty = "org.freedesktop.Secret.Item.Attributes"
	// contentType is the content type stored with each secret.
	contentType = "text/plain"
	// defaultAlias names the default collection.
	defaultAlias = "default"
	// secretFields is the number of fields in a secret, (oayays).
	secretFields = 4
)

// openSession agrees on a session key with the service.
func (c *client) openSession(ctx context.Context) error {

	keys, err := dhKeyPair()
	if err != nil {
		return err
	}

	body, err := c.call(ctx, servicePath, serviceInterface, "OpenSession", "sv",
		dhAlgorithm, dbus.MakeVariant("ay", keys.pub.FillBytes(make([]byte, dhPrimeLen))))
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}

	output, okOutput := variantValue[[]byte](body, 0)
	path, okPath := value[dbus.ObjectPath](body, 1)

	if !okOutput || !okPath {
		return fmt.Errorf("open session: %w", errBadReply)
	}

	key, err := dhSessionKey(keys.priv, new(big.Int).SetBytes(output))
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}

	c.session = &secretSession{path: path, key: key}

	return nil
}

// defaultCollection returns the path of the default collection.
func (c *client) defaultCollection(ctx context.Context) (dbus.ObjectPath, error) {

	body, err := c.call(ctx, servicePath, serviceInterface, "ReadAlias", "s", defaultAlias)
	if err != nil {
		return "", fmt.Errorf("find the default collection: %w", err)
	}

	path, ok := value[dbus.ObjectPath](body, 0)
	if !ok {
		return "", fmt.Errorf("find the default collection: %w", errBadReply)
	}

	if path == dbus.RootPath {
		return "", ErrNoDefaultCollection
	}

	return path, nil
}

// unlock unlocks objects, prompting the user if the service asks to.
func (c *client) unlock(ctx context.Context, objects []dbus.ObjectPath) error {

	body, err := c.call(ctx, servicePath, serviceInterface, "Unlock", "ao", objects)
	if err != nil {
		return fmt.Errorf("unlock: %w", err)
	}

	prompt, ok := value[dbus.ObjectPath](body, 1)
	if !ok {
		return fmt.Errorf("unlock: %w", errBadReply)
	}

	if prompt != dbus.RootPath {
		if err := c.prompt(ctx, prompt); err != nil {
			return fmt.Errorf("unlock: %w", err)
		}
	}

	return nil
}

// createItem stores secret in collection under attrs, replacing any item
// with the same attributes.
func (c *client) createItem(
	ctx context.Context, collection dbus.ObjectPath, label string, attrs map[string]string, secret []byte,
) error {

	encrypted, err := c.session.encrypt(secret)
	if err != nil {
		return err
	}

	props := map[string]dbus.Variant{
		labelProperty:      dbus.MakeVariant("s", label),
		attributesProperty: dbus.MakeVariant("a{ss}", attrs),
	}

	body, err := c.call(ctx, collection, collectionInterface, "CreateItem", "a{sv}(oayays)b",
		props, []any{c.session.path, encrypted.iv, encrypted.ciphertext, contentType}, true)
	if err != nil {
		return fmt.Errorf("create item: %w", err)
	}

	prompt, ok := value[dbus.ObjectPath](body, 1)
	if !ok {
		return fmt.Errorf("create item: %w", errBadReply)
	}

	if prompt != dbus.RootPath {
		if err := c.prompt(ctx, prompt); err != nil {
			return fmt.Errorf("create item: %w", err)
		}
	}

	return nil
}

// searchItems returns the items whose attributes include attrs,
// unlocking the locked ones.
func (c *client) searchItems(ctx context.Context, attrs map[string]string) ([]dbus.ObjectPath, error) {

	body, err := c.call(ctx, servicePath, serviceInterface, "SearchItems", "a{ss}", attrs)
	if err != nil {
		return nil, fmt.Errorf("search items: %w", err)
	}

	unlocked, okUnlocked := objectPaths(body, 0)
	locked, okLocked := objectPaths(body, 1)

	if !okUnlocked || !okLocked {
		return nil, fmt.Errorf("search items: %w", errBadReply)
	}

	if len(locked) > 0 {
		if err := c.unlock(ctx, locked); err != nil {
			return nil, err
		}
	}

	return append(unlocked, locked...), nil
}

// secret returns item's secret, decrypted.
func (c *client) secret(ctx context.Context, item dbus.ObjectPath) ([]byte, error) {

	body, err := c.call(ctx, item, itemInterface, "GetSecret", "o", c.session.path)
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}

	fields, ok := value[[]any](body, 0)
	if !ok || len(fields) != secretFields {
		return nil, fmt.Errorf("get secret: %w", errBadReply)
	}

	iv, okIV := fields[1].([]byte)
	ciphertext, okValue := fields[2].([]byte)

	if !okIV || !okValue {
		return nil, fmt.Errorf("get secret: %w", errBadReply)
	}

	return c.session.decrypt(iv, ciphertext)
}

// deleteItem deletes item.
func (c *client) deleteItem(ctx context.Context, item dbus.ObjectPath) error {

	body, err := c.call(ctx, item, itemInterface, "Delete", "")
	if err != nil {
		return fmt.Errorf("delete item: %w", err)
	}

	prompt, ok := value[dbus.ObjectPath](body, 0)
	if !ok {
		return fmt.Errorf("delete item: %w", errBadReply)
	}

	if prompt != dbus.RootPath {
		if err := c.prompt(ctx, prompt); err != nil {
			return fmt.Errorf("delete item: %w", err)
		}
	}

	return nil
}

// prompt shows the prompt at path and waits for the user to complete it.
func (c *client) prompt(ctx context.Context, path dbus.ObjectPath) error {

	rule := fmt.Sprintf("type='signal',interface='%s',member='Completed',path='%s'", promptInterface, path)
	if err := c.conn.AddMatch(ctx, rule); err != nil {
		return fmt.Errorf("watch prompt: %w", err)
	}

	if _, err := c.call(ctx, path, promptInterface, "Prompt", "s", ""); err != nil {
		return fmt.Errorf("show prompt: %w", err)
	}

	m, err := c.conn.WaitSignal(ctx, func(m *dbus.Message) bool {
		return m.Path == path && m.Interface == promptInterface && m.Member == "Completed"
	})
	if err != nil {
		return fmt.Errorf("wait for prompt: %w", err)
	}

	dismissed, ok := value[bool](m.Body, 0)

	switch {
	case !ok:
		return fmt.Errorf("prompt: %w", errBadReply)
	case dismissed:
		return ErrDismissed
	default:
		return nil
	}
}

// call calls a Secret Service method, reporting the bus errors that mean
// there's no service as [ErrUnavailable].
func (c *client) call(
	ctx context.Context, path dbus.ObjectPath, iface, member string, sig dbus.Signature, args ...any,
) ([]any, error) {

	body, err := c.conn.Call(ctx, &dbus.Call{
		Destination: serviceName, Path: path, Interface: iface, Member: member, Signature: sig, Args: args,
	})

	var replyErr *dbus.Error
	if errors.As(err, &replyErr) && unavailable(replyErr.Name) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	if err != nil {
		return nil, fmt.Errorf("%s.%s: %w", iface, member, err)
	}

	return body, nil
}

// unavailable reports whether a bus error name means there's no Secret
// Service on the bus, or none that speaks the session algorithm.
func unavailable(name string) bool {

	switch name {
	case "org.freedesktop.DBus.Error.ServiceUnknown",
		"org.freedesktop.DBus.Error.NameHasNoOwner",
		"org.freedesktop.DBus.Error.NoReply",
		"org.freedesktop.DBus.Error.NotSupported",
		"org.freedesktop.DBus.Error.Spawn.ChildExited":
		return true
	default:
		return false
	}
}

// value returns body[i] as a T.
func value[T any](body []any, i int) (T, bool) {

	var zero T

	if i >= len(body) {
		return zero, false
	}

	v, ok := body[i].(T)

	return v, ok
}

// variantValue returns the value in the variant body[i] as a T.
func variantValue[T any](body []any, i int) (T, bool) {

	var zero T

	v, ok := value[dbus.Variant](body, i)
	if !ok {
		return zero, false
	}

	x, ok := v.Value.(T)

	return x, ok
}

// objectPaths returns body[i], an array of object paths.
func objectPaths(body []any, i int) ([]dbus.ObjectPath, bool) {

	list, ok := value[[]any](body, i)
	if !ok {
		return nil, false
	}

	paths := make([]dbus.ObjectPath, 0, len(list))

	for _, v := range list {
		p, ok := v.(dbus.ObjectPath)
		if !ok {
			return nil, false
		}

		paths = append(paths, p)
	}

	return paths, true
}
