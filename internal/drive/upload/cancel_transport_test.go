package upload_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
)

// cancelTransport cancels a context the first time it sees a request whose
// path starts with prefix, then forwards the request (which then fails with
// the canceled context).
type cancelTransport struct {
	// base performs the real round trips.
	base *http.Transport
	// prefix selects the request that triggers cancel.
	prefix string
	// cancel cancels the upload's context.
	cancel context.CancelFunc
	// once makes cancel fire on the first match only.
	once sync.Once
}

// RoundTrip implements [http.RoundTripper].
//
//nolint:wrapcheck // a RoundTripper returns its base transport's errors unchanged
func (ct *cancelTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	if strings.HasPrefix(req.URL.Path, ct.prefix) {
		ct.once.Do(ct.cancel)

		<-req.Context().Done()
	}

	return ct.base.RoundTrip(req)
}
