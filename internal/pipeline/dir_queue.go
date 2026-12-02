package pipeline

import "sync"

// dirQueue is a concurrency-safe depth-first (LIFO) directory work stack
// that tracks pending work so folder workers exit cleanly once every
// discovered directory and its children finish, without deadlocking when
// folder workers both push and pop.
type dirQueue struct {
	// mu guards stack, pending, and closed.
	mu sync.Mutex
	// cond wakes workers waiting for work or termination.
	cond *sync.Cond
	// stack holds queued directories in LIFO order to bound memory to
	// O(depth * fanout).
	stack []dirTask
	// pending counts queued plus currently active directory tasks.
	pending int
	// closed is set when cancellation stops further directory processing.
	closed bool
}

// newDirQueue allocates a [dirQueue] seeded with initial.
func newDirQueue(initial *dirTask) *dirQueue {

	q := &dirQueue{
		stack:   []dirTask{*initial},
		pending: 1,
	}
	q.cond = sync.NewCond(&q.mu)

	return q
}

// push enqueues task for a folder worker and increments the pending count.
// Ignored if q is already closed.
func (q *dirQueue) push(task *dirTask) {

	q.mu.Lock()
	if !q.closed {
		q.pending++
		q.stack = append(q.stack, *task)
		q.cond.Signal()
	}

	q.mu.Unlock()
}

// pop removes the next directory task in LIFO order, blocking until one is
// available or all pending work completes (or q is closed).
func (q *dirQueue) pop() (dirTask, bool) {

	q.mu.Lock()
	defer q.mu.Unlock()

	for len(q.stack) == 0 && q.pending > 0 && !q.closed {
		q.cond.Wait()
	}

	if q.closed || len(q.stack) == 0 {
		return dirTask{}, false
	}

	last := len(q.stack) - 1
	task := q.stack[last]
	q.stack[last] = dirTask{}
	q.stack = q.stack[:last]

	return task, true
}

// done marks one popped directory task complete and wakes waiting workers
// when no pending work remains.
func (q *dirQueue) done() {

	q.mu.Lock()
	q.pending--
	if q.pending <= 0 {
		q.cond.Broadcast()
	}

	q.mu.Unlock()
}

// close terminates pop waiters immediately on cancellation or fatal error.
func (q *dirQueue) close() {

	q.mu.Lock()
	q.closed = true
	q.stack = nil
	q.cond.Broadcast()
	q.mu.Unlock()
}
