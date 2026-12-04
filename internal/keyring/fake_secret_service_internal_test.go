package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
	"github.com/jonreyna/neutron/internal/dbus/dbustest"
)

// fakeSecretService is a Secret Service on a fake bus, with one
// collection, for testing the client without a real keyring. It keeps
// secrets in the clear so tests can check what arrived.
type fakeSecretService struct {
	bus *dbustest.Bus

	mu sync.Mutex
	// key is the session key of the last session opened.
	key []byte
	// attrs and secrets hold each item's attributes and plaintext.
	attrs   map[dbus.ObjectPath]map[string]string
	secrets map[dbus.ObjectPath][]byte
	// labels holds each item's label.
	labels map[dbus.ObjectPath]string
	next   int

	// locked makes the collection and its items locked until a prompt
	// completes.
	locked bool
	// dismiss makes every prompt end dismissed.
	dismiss bool
	// noDefault makes the service have no default collection.
	noDefault bool
	// absent makes the service answer like a bus where no Secret Service
	// runs.
	absent bool
}

const (
	// fakeCollection is the fake's one collection.
	fakeCollection = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	// fakePrompt is the path of every prompt the fake shows.
	fakePrompt = dbus.ObjectPath("/org/freedesktop/secrets/prompt/p1")
	// fakeSession is the path of every session the fake opens.
	fakeSession = dbus.ObjectPath("/org/freedesktop/secrets/session/s1")
)

// newFakeSecretService starts f on a fake bus and returns a Store that
// talks to it.
func newFakeSecretService(t *testing.T, f *fakeSecretService) *Store {

	t.Helper()

	f.attrs = make(map[dbus.ObjectPath]map[string]string)
	f.secrets = make(map[dbus.ObjectPath][]byte)
	f.labels = make(map[dbus.ObjectPath]string)
	f.bus = dbustest.New(t, f.handle)

	return New(func(k string) string {

		if k == "DBUS_SESSION_BUS_ADDRESS" {
			return f.bus.Address
		}

		return ""
	})
}

// handle answers one call.
func (f *fakeSecretService) handle(call *dbus.Message) dbustest.Reply {

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.absent {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.ServiceUnknown", "no secrets service")
	}

	switch call.Interface + "." + call.Member {
	case serviceInterface + ".OpenSession":
		return f.openSession(call.Body)
	case serviceInterface + ".ReadAlias":
		if f.noDefault {
			return dbustest.Reply{Signature: "o", Body: []any{dbus.RootPath}}
		}

		return dbustest.Reply{Signature: "o", Body: []any{fakeCollection}}
	case serviceInterface + ".Unlock":
		return f.unlock(call.Body)
	case promptInterface + ".Prompt":
		return f.prompt()
	case collectionInterface + ".CreateItem":
		return f.createItem(call.Body)
	case serviceInterface + ".SearchItems":
		return f.searchItems(call.Body)
	case itemInterface + ".GetSecret":
		return f.getSecret(call.Path)
	case itemInterface + ".Delete":
		delete(f.secrets, call.Path)
		delete(f.attrs, call.Path)

		return dbustest.Reply{Signature: "o", Body: []any{dbus.RootPath}}
	default:
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.UnknownMethod", call.Member)
	}
}

// openSession runs the service side of the key agreement.
func (f *fakeSecretService) openSession(args []any) dbustest.Reply {

	input, okInput := variantValue[[]byte](args, 1)
	if alg, ok := value[string](args, 0); !ok || alg != dhAlgorithm || !okInput {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.NotSupported", "algorithm")
	}

	p := dhPrime()

	priv, err := rand.Int(rand.Reader, new(big.Int).Sub(p, big.NewInt(3)))
	if err != nil {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.Failed", err.Error())
	}

	priv.Add(priv, big.NewInt(2))

	shared := new(big.Int).Exp(new(big.Int).SetBytes(input), priv, p).FillBytes(make([]byte, 128))

	if f.key, err = hkdf.Key(sha256.New, shared, nil, "", 16); err != nil {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.Failed", err.Error())
	}

	pub := new(big.Int).Exp(big.NewInt(2), priv, p).Bytes()

	return dbustest.Reply{Signature: "vo", Body: []any{dbus.MakeVariant("ay", pub), fakeSession}}
}

// unlock unlocks at once when unlocked, and asks for a prompt when
// locked.
func (f *fakeSecretService) unlock(args []any) dbustest.Reply {

	if f.locked {
		return dbustest.Reply{Signature: "aoo", Body: []any{[]any(nil), fakePrompt}}
	}

	objects, ok := value[[]any](args, 0)
	if !ok {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.InvalidArgs", "objects")
	}

	return dbustest.Reply{Signature: "aoo", Body: []any{objects, dbus.RootPath}}
}

// prompt completes or dismisses the prompt, sending Completed.
func (f *fakeSecretService) prompt() dbustest.Reply {

	result := dbus.MakeVariant("ao", []any{fakeCollection})
	if f.dismiss {
		result = dbus.MakeVariant("ao", []any(nil))
	} else {
		f.locked = false
	}

	err := f.bus.Emit(&dbus.Message{
		Path: fakePrompt, Interface: promptInterface, Member: "Completed", Signature: "bv", Body: []any{f.dismiss, result},
	})
	if err != nil {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.Failed", err.Error())
	}

	return dbustest.Reply{}
}

// createItem decrypts and stores a secret, replacing the item with the
// same attributes.
func (f *fakeSecretService) createItem(args []any) dbustest.Reply {

	if f.locked {
		return dbustest.ErrorReply("org.freedesktop.Secret.Error.IsLocked", "locked")
	}

	props, okProps := value[map[any]any](args, 0)
	secret, okSecret := value[[]any](args, 1)

	if !okProps || !okSecret || len(secret) != secretFields {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.InvalidArgs", "item")
	}

	attrs := stringMap(props[attributesProperty])
	label, okLabel := variantValue[string]([]any{props[labelProperty]}, 0)
	iv, okIV := secret[1].([]byte)
	ciphertext, okValue := secret[2].([]byte)

	plain, ok := f.decrypt(iv, ciphertext)
	if !ok || !okLabel || !okIV || !okValue {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.InvalidArgs", "secret")
	}

	path := f.find(attrs)
	if path == "" {
		f.next++
		path = fakeCollection + "/" + dbus.ObjectPath(strconv.Itoa(f.next))
	}

	f.attrs[path], f.secrets[path], f.labels[path] = attrs, plain, label

	return dbustest.Reply{Signature: "oo", Body: []any{path, dbus.RootPath}}
}

// searchItems returns the items whose attributes include the query.
func (f *fakeSecretService) searchItems(args []any) dbustest.Reply {

	query := stringMap(dbus.MakeVariant("a{ss}", args[0]))

	var found []any

	for _, path := range slices.Sorted(maps.Keys(f.attrs)) {
		if matches(f.attrs[path], query) {
			found = append(found, path)
		}
	}

	if f.locked {
		return dbustest.Reply{Signature: "aoao", Body: []any{[]any(nil), found}}
	}

	return dbustest.Reply{Signature: "aoao", Body: []any{found, []any(nil)}}
}

// getSecret returns an item's secret, encrypted under the session key.
func (f *fakeSecretService) getSecret(path dbus.ObjectPath) dbustest.Reply {

	plain, ok := f.secrets[path]

	switch {
	case !ok:
		return dbustest.ErrorReply("org.freedesktop.Secret.Error.NoSuchObject", string(path))
	case f.locked:
		return dbustest.ErrorReply("org.freedesktop.Secret.Error.IsLocked", "locked")
	}

	block, err := aes.NewCipher(f.key)
	if err != nil {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.Failed", err.Error())
	}

	n := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(slices.Clone(plain), slices.Repeat([]byte{byte(n)}, n)...)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return dbustest.ErrorReply("org.freedesktop.DBus.Error.Failed", err.Error())
	}

	ciphertext := make([]byte, len(padded))

	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	return dbustest.Reply{Signature: "(oayays)", Body: []any{[]any{fakeSession, iv, ciphertext, contentType}}}
}

// decrypt decrypts a secret the client sent.
func (f *fakeSecretService) decrypt(iv, ciphertext []byte) ([]byte, bool) {

	block, err := aes.NewCipher(f.key)
	if err != nil || len(iv) != aes.BlockSize || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, false
	}

	padded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)

	n := int(padded[len(padded)-1])
	if n == 0 || n > aes.BlockSize {
		return nil, false
	}

	return padded[:len(padded)-n], true
}

// find returns the item with exactly attrs, or "".
func (f *fakeSecretService) find(attrs map[string]string) dbus.ObjectPath {

	for path, a := range f.attrs {
		if maps.Equal(a, attrs) {
			return path
		}
	}

	return ""
}

// item returns the stored label and plaintext of the one item for
// profile, and how many items there are for it.
func (f *fakeSecretService) item(profile string) (string, []byte, int) {

	f.mu.Lock()
	defer f.mu.Unlock()

	var (
		label  string
		secret []byte
		n      int
	)

	for path, a := range f.attrs {
		if a["profile"] == profile && a["xdg:schema"] == schema {
			label, secret = f.labels[path], f.secrets[path]
			n++
		}
	}

	return label, secret, n
}

// stringMap returns a decoded a{ss} variant as a map[string]string,
// leaving out any pair that isn't two strings.
func stringMap(v any) map[string]string {

	out := map[string]string{}

	m, ok := variantValue[map[any]any]([]any{v}, 0)
	if !ok {
		return out
	}

	for k, v := range m {
		ks, okKey := k.(string)
		vs, okValue := v.(string)

		if okKey && okValue {
			out[ks] = vs
		}
	}

	return out
}

// matches reports whether attrs includes every pair in query.
func matches(attrs, query map[string]string) bool {

	for k, v := range query {
		if attrs[k] != v {
			return false
		}
	}

	return true
}
