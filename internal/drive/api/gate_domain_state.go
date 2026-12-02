package api

import (
	"sync"
	"time"
)

// gateDomainState holds concurrency slots and cooldown timing for one
// pacing [Domain].
type gateDomainState struct {
	// sem bounds in-flight requests for this domain.
	sem chan struct{}
	// mu protects pausedUntil and consecutiveErrs.
	mu sync.Mutex
	// pausedUntil is the earliest time the next request may proceed.
	pausedUntil time.Time
	// consecutiveErrs counts back-to-back 5xx or transport failures for
	// exponential backoff.
	consecutiveErrs int
}

// newGateDomainState initializes a domain state with cap concurrency slots.
func newGateDomainState(limit int) *gateDomainState {
	return &gateDomainState{
		sem: make(chan struct{}, limit),
	}
}

// pauseUntil returns the current cooldown deadline for this domain.
func (s *gateDomainState) pauseUntil() time.Time {

	s.mu.Lock()
	until := s.pausedUntil
	s.mu.Unlock()

	return until
}

// extendPause moves pausedUntil forward to at least until.
func (s *gateDomainState) extendPause(until time.Time) {

	s.mu.Lock()
	if until.After(s.pausedUntil) {
		s.pausedUntil = until
	}

	s.mu.Unlock()
}

// recordFailure increments the consecutive failure count and returns the
// new count.
func (s *gateDomainState) recordFailure() int {

	s.mu.Lock()
	s.consecutiveErrs++
	n := s.consecutiveErrs
	s.mu.Unlock()

	return n
}

// recordSuccess clears the consecutive failure count.
func (s *gateDomainState) recordSuccess() {

	s.mu.Lock()
	s.consecutiveErrs = 0
	s.mu.Unlock()
}

// releaseSlot frees one in-flight slot if one is currently held.
func (s *gateDomainState) releaseSlot() {

	select {
	case <-s.sem:
	default:
	}
}
