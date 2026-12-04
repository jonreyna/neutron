package keyring

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jonreyna/neutron/internal/dbus"
)

// Store keeps one secret per neutron profile in the Secret Service.
type Store struct {
	getenv func(string) string
}

const (
	// schema is the xdg:schema attribute that marks neutron's items.
	schema = "dev.jonreyna.neutron.Session"
	// defaultTimeout bounds an operation whose context has no deadline,
	// long enough for the user to answer an unlock prompt.
	defaultTimeout = 2 * time.Minute
)

// New returns a store that finds the session bus through getenv, which is
// [os.Getenv] outside tests.
func New(getenv func(string) string) *Store { return &Store{getenv: getenv} }

// Save stores secret for profile in the default collection, replacing
// the secret saved before.
func (s *Store) Save(ctx context.Context, profile string, secret []byte) error {

	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()

	c, err := s.open(ctx)
	if err != nil {
		return err
	}

	defer c.close()

	collection, err := c.defaultCollection(ctx)
	if err != nil {
		return err
	}

	if err := c.unlock(ctx, []dbus.ObjectPath{collection}); err != nil {
		return err
	}

	return c.createItem(ctx, collection, "neutron session for profile "+profile, attributes(profile), secret)
}

// Load returns the secret stored for profile, or [ErrNotFound], which it
// wraps with [fs.ErrNotExist] so callers can test for a missing secret
// without importing this package. Where there's no session bus at all,
// its [ErrUnavailable] wraps [fs.ErrNotExist] too.
func (s *Store) Load(ctx context.Context, profile string) ([]byte, error) {

	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()

	c, err := s.open(ctx)
	if err != nil {
		return nil, err
	}

	defer c.close()

	items, err := c.searchItems(ctx, attributes(profile))
	if err != nil {
		return nil, err
	}

	if len(items) == 0 {
		return nil, fmt.Errorf("profile %q: %w: %w", profile, ErrNotFound, fs.ErrNotExist)
	}

	return c.secret(ctx, items[0])
}

// Delete removes every secret stored for profile. It returns nil when
// there's none.
func (s *Store) Delete(ctx context.Context, profile string) error {

	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()

	c, err := s.open(ctx)
	if err != nil {
		return err
	}

	defer c.close()

	items, err := c.searchItems(ctx, attributes(profile))
	if err != nil {
		return err
	}

	var errs []error

	for _, item := range items {
		errs = append(errs, c.deleteItem(ctx, item))
	}

	return errors.Join(errs...)
}

// open connects to the session bus and opens a Secret Service session.
func (s *Store) open(ctx context.Context) (*client, error) {

	// With no session bus at all, nothing can have been stored, so the
	// error also wraps fs.ErrNotExist, as a missing secret's does.
	address, err := dbus.SessionBusAddress(s.getenv)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrUnavailable, err, fs.ErrNotExist)
	}

	conn, err := dbus.Dial(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	c := &client{conn: conn}
	if err := c.openSession(ctx); err != nil {
		c.close()

		return nil, err
	}

	return c, nil
}

// close ends the connection, which also ends the session and clears its
// key.
func (c *client) close() {

	if c.session != nil {
		clear(c.session.key)
	}

	//nolint:errcheck,gosec // G104: the secret was already saved or read; a failed close loses nothing
	c.conn.Close()
}

// attributes returns the lookup attributes of profile's item.
func attributes(profile string) map[string]string {
	return map[string]string{"xdg:schema": schema, "application": "neutron", "profile": profile}
}

// withDefaultTimeout returns ctx with [defaultTimeout] applied when it
// has no deadline of its own.
func withDefaultTimeout(ctx context.Context) (context.Context, context.CancelFunc) {

	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}

	return context.WithTimeout(ctx, defaultTimeout)
}
