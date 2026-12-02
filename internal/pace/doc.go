// Package pace provides Neutron's adaptive AIMD request gate and a
// size-classed [sync.Pool] for file and block buffers.
//
// [Gate] implements [github.com/jonreyna/neutron/internal/drive.GateInterface]
// with independent additive-increase, multiplicative-decrease controllers for
// [api.DomainAPI] and [api.DomainStorage]. On HTTP 429 (or 503 with
// Retry-After) it pauses every worker in that domain and halves concurrency
// at most once per cooldown period. After a quiet period with enough
// completed requests it increases concurrency by one up to the domain cap.
// On human verification (CAPTCHA), it stops both domains immediately and
// never retries automatically.
package pace
