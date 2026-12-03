package watch_test

import (
	"fmt"
	"sync"

	"github.com/jonreyna/neutron/internal/watch"
)

// watcherStatusOnAdd wraps a watch.WatcherInterface and records the state
// status.json shows when the daemon adds its first watch.
type watcherStatusOnAdd struct {
	// WatcherInterface delegates every call.
	watch.WatcherInterface
	// stateDir holds the daemon's status.json.
	stateDir string
	// once limits the recording to the first AddWatch.
	once sync.Once
	// state is status.json's state at the first AddWatch, or "" if the
	// file didn't exist yet.
	state string
}

// AddWatch records the status state on the first call, then delegates.
func (w *watcherStatusOnAdd) AddWatch(dirPath string) (int32, error) {

	w.once.Do(func() {
		if st, err := watch.ReadStatus(w.stateDir); err == nil {
			w.state = st.State
		}
	})

	wd, err := w.WatcherInterface.AddWatch(dirPath)
	if err != nil {
		return 0, fmt.Errorf("delegate AddWatch: %w", err)
	}

	return wd, nil
}
