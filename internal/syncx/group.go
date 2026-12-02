package syncx

import (
	"context"
	"sync"
)

// Group runs a collection of goroutines working on subtasks of a common
// task, cancels its derived context on the first non-nil error, and
// optionally caps active concurrency with [Group.SetLimit]. The zero value
// is ready for use without cancellation.
type Group struct {
	// cancel cancels the derived context when a subtask fails or Wait ends.
	cancel context.CancelCauseFunc
	// wg waits for all launched goroutines to finish.
	wg sync.WaitGroup
	// sem bounds the number of active goroutines when non-nil.
	sem chan struct{}
	// errOnce records only the first non-nil error returned by a subtask.
	errOnce sync.Once
	// err holds the first non-nil error returned by a subtask.
	err error
}

// NewGroup returns a new [Group] and a derived context canceled the first
// time a function passed to [Group.Go] returns a non-nil error, or when
// [Group.Wait] returns, whichever occurs first.
func NewGroup(ctx context.Context) (*Group, context.Context) {

	derived, cancel := context.WithCancelCause(ctx)

	return &Group{cancel: cancel}, derived
}

// SetLimit bounds the number of active goroutines in g to at most n. A
// non-positive value removes the limit. SetLimit must be called before any
// goroutine is active in g.
func (g *Group) SetLimit(n int) {

	if n <= 0 {
		g.sem = nil

		return
	}

	g.sem = make(chan struct{}, n)
}

// Go calls fn in a new goroutine, blocking first if the concurrency limit
// configured by [Group.SetLimit] is full. The first non-nil error cancels
// the group's context and is returned by [Group.Wait].
func (g *Group) Go(fn func() error) {

	if g.sem != nil {
		g.sem <- struct{}{}
	}

	g.start(fn)
}

// TryGo calls fn in a new goroutine only if the concurrency limit has a free
// slot, reporting whether fn was started.
func (g *Group) TryGo(fn func() error) bool {

	if g.sem != nil {
		select {
		case g.sem <- struct{}{}:
		default:
			return false
		}
	}

	g.start(fn)

	return true
}

// Wait blocks until all goroutines launched by [Group.Go] or [Group.TryGo]
// have returned, cancels the derived context, and returns the first non-nil
// error from them.
func (g *Group) Wait() error {

	g.wg.Wait()

	if g.cancel != nil {
		g.cancel(g.err)
	}

	return g.err
}

// start launches one goroutine once any concurrency slot has been acquired.
func (g *Group) start(fn func() error) {

	g.wg.Add(1)

	go func() {
		defer g.done()

		if err := fn(); err != nil {
			g.errOnce.Do(func() {
				g.err = err
				if g.cancel != nil {
					g.cancel(err)
				}
			})
		}
	}()
}

// done releases any concurrency slot and decrements the WaitGroup.
func (g *Group) done() {

	if g.sem != nil {
		<-g.sem
	}

	g.wg.Done()
}
