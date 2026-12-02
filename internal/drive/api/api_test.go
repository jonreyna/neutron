package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime/debug"
	"sync"
	"testing"
	"time"
)

// errConnectionReset simulates a dropped transport connection in tests.
var errConnectionReset = errors.New("connection reset")

// TestAppVersion verifies x-pm-appversion formatting and fallback defaults.
func TestAppVersion(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		version  string
		channel  string
		revision string
		want     string
	}{
		{
			name: "defaults when empty",
			want: "external-drive-jonreyna_neutron@0.0.0-alpha+dev",
		},
		{
			name:     "strips leading v and truncates revision",
			version:  "v1.2.3",
			channel:  "stable",
			revision: "0123456789abcdef",
			want:     "external-drive-jonreyna_neutron@1.2.3-stable+01234567",
		},
		{
			name:     "normalizes beta channel case",
			version:  "0.4.0",
			channel:  "BETA",
			revision: "abc123",
			want:     "external-drive-jonreyna_neutron@0.4.0-beta+abc123",
		},
		{
			name:     "unknown channel falls back to alpha",
			version:  "0.5.0",
			channel:  "nightly",
			revision: "deadbeef",
			want:     "external-drive-jonreyna_neutron@0.5.0-alpha+deadbeef",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got := AppVersion(tc.version, tc.channel, tc.revision)
			if got != tc.want {
				t.Fatalf("AppVersion(%q, %q, %q) = %q, want %q", tc.version, tc.channel, tc.revision, got, tc.want)
			}
		})
	}
}

// TestAppVersionFromBuildInfo verifies extracting version, channel, and git
// revision from [debug.BuildInfo].
func TestAppVersionFromBuildInfo(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{
			name: "nil build info uses defaults",
			info: nil,
			want: "external-drive-jonreyna_neutron@0.0.0-alpha+dev",
		},
		{
			name: "devel build with vcs revision",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abcdef0123456789"},
				},
			},
			want: "external-drive-jonreyna_neutron@0.0.0-alpha+abcdef01",
		},
		{
			name: "tagged beta build with vcs revision",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.9.1-beta"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "112233445566"},
				},
			},
			want: "external-drive-jonreyna_neutron@0.9.1-beta+11223344",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got := appVersionFromBuildInfo(tc.info)
			if got != tc.want {
				t.Fatalf("appVersionFromBuildInfo() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestParseRetryAfter verifies delta-seconds, HTTP-date, and invalid
// Retry-After header parsing.
func TestParseRetryAfter(t *testing.T) {

	t.Parallel()

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name   string
		header string
		want   time.Duration
		wantOK bool
	}{
		{
			name:   "empty header",
			header: "",
			want:   0,
			wantOK: false,
		},
		{
			name:   "delta seconds",
			header: "15",
			want:   15 * time.Second,
			wantOK: true,
		},
		{
			name:   "zero seconds",
			header: "0",
			want:   0,
			wantOK: true,
		},
		{
			name:   "negative seconds rejected",
			header: "-5",
			want:   0,
			wantOK: false,
		},
		{
			name:   "future HTTP date",
			header: now.Add(42 * time.Second).Format(http.TimeFormat),
			want:   42 * time.Second,
			wantOK: true,
		},
		{
			name:   "past HTTP date clamps to zero",
			header: now.Add(-10 * time.Second).Format(http.TimeFormat),
			want:   0,
			wantOK: true,
		},
		{
			name:   "invalid string",
			header: "not-a-date",
			want:   0,
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, ok := ParseRetryAfter(tc.header, now)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("ParseRetryAfter(%q) = (%v, %v), want (%v, %v)", tc.header, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestDecodeAPIError verifies Proton error code mapping, ConflictError
// detail decoding, and Retry-After preservation.
func TestDecodeAPIError(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name         string
		status       int
		headers      http.Header
		body         string
		wantSentinel error
		wantCode     Code
		wantConflict *ConflictError
	}{
		{
			name:         "not found 2501 maps to ErrNotFound",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":2501,"Error":"link does not exist"}`,
			wantSentinel: ErrNotFound,
			wantCode:     CodeNotExists,
		},
		{
			name:         "human verification 9001 maps to ErrHumanVerification",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":9001,"Error":"human verification required"}`,
			wantSentinel: ErrHumanVerification,
			wantCode:     CodeHumanVerificationRequired,
		},
		{
			name:         "quota 200001 maps to ErrQuotaExceeded",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":200001,"Error":"insufficient quota"}`,
			wantSentinel: ErrQuotaExceeded,
			wantCode:     CodeInsufficientQuota,
		},
		{
			name:         "quota 200002 maps to ErrQuotaExceeded",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":200002,"Error":"insufficient space"}`,
			wantSentinel: ErrQuotaExceeded,
			wantCode:     CodeInsufficientSpace,
		},
		{
			name:         "quota 200003 maps to ErrQuotaExceeded",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":200003,"Error":"max file size"}`,
			wantSentinel: ErrQuotaExceeded,
			wantCode:     CodeMaxFileSizeFreeUser,
		},
		{
			name:         "quota 200100 maps to ErrQuotaExceeded",
			status:       http.StatusUnprocessableEntity,
			body:         `{"Code":200100,"Error":"insufficient volume quota"}`,
			wantSentinel: ErrQuotaExceeded,
			wantCode:     CodeInsufficientVolumeQuota,
		},
		{
			name:         "http 401 maps to ErrUnauthorized",
			status:       http.StatusUnauthorized,
			body:         `{"Code":401,"Error":"invalid access token"}`,
			wantSentinel: ErrUnauthorized,
			wantCode:     401,
		},
		{
			name:     "conflict 2500 decodes ConflictError details",
			status:   http.StatusUnprocessableEntity,
			body:     `{"Code":2500,"Error":"already exists","Details":{"ConflictLinkID":"link-9","ConflictRevisionID":"rev-1","ConflictDraftRevisionID":"rev-2","ConflictDraftClientUID":"cli-7"}}`,
			wantCode: CodeAlreadyExists,
			wantConflict: &ConflictError{
				ExistingID:       "link-9",
				ActiveRevisionID: "rev-1",
				DraftRevisionID:  "rev-2",
				DraftClientUID:   "cli-7",
			},
		},
		{
			name:     "conflict 2500 falls back to deprecated RevisionID",
			status:   http.StatusConflict,
			body:     `{"Code":2500,"Error":"draft exists","Details":{"ConflictLinkID":"link-3","RevisionID":"rev-draft"}}`,
			wantCode: CodeAlreadyExists,
			wantConflict: &ConflictError{
				ExistingID:      "link-3",
				DraftRevisionID: "rev-draft",
			},
		},
		{
			name:    "non-json 429 carries Retry-After",
			status:  http.StatusTooManyRequests,
			headers: http.Header{"Retry-After": {"7"}},
			body:    "rate limited",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			err := decodeAPIError(tc.status, tc.headers, []byte(tc.body))
			if err == nil {
				t.Fatal("decodeAPIError() = nil, want error")
			}

			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As(*Error) = false for %T (%v)", err, err)
			}

			if apiErr.Status != tc.status || apiErr.Code != tc.wantCode {
				t.Fatalf("apiErr = (status %d, code %d), want (%d, %d)", apiErr.Status, apiErr.Code, tc.status, tc.wantCode)
			}

			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantSentinel)
			}

			if tc.headers.Get("Retry-After") == "7" && apiErr.RetryAfter != 7*time.Second {
				t.Fatalf("RetryAfter = %v, want 7s", apiErr.RetryAfter)
			}

			if tc.wantConflict != nil {
				var ce *ConflictError
				if !errors.As(err, &ce) {
					t.Fatalf("errors.As(*ConflictError) = false for %T", err)
				}

				if ce.ExistingID != tc.wantConflict.ExistingID ||
					ce.ActiveRevisionID != tc.wantConflict.ActiveRevisionID ||
					ce.DraftRevisionID != tc.wantConflict.DraftRevisionID ||
					ce.DraftClientUID != tc.wantConflict.DraftClientUID {
					t.Fatalf("ConflictError = %+v, want %+v", ce, tc.wantConflict)
				}

				if !json.Valid(apiErr.Details) {
					t.Fatalf("apiErr.Details = %q, want valid JSON", apiErr.Details)
				}
			}
		})
	}
}

// TestGateDefaultRetryAfterAndBackoff verifies cooldown computation for
// 429 Retry-After headers, missing Retry-After defaults, 5xx, and errors.
func TestGateDefaultRetryAfterAndBackoff(t *testing.T) {

	t.Parallel()

	baseNow := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		resp      *http.Response
		obsErr    error
		maxJitter time.Duration
		wantMin   time.Duration
		wantMax   time.Duration
	}{
		{
			name: "429 with delta seconds",
			resp: &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Retry-After": {"4"}},
			},
			maxJitter: -1,
			wantMin:   4 * time.Second,
			wantMax:   4 * time.Second,
		},
		{
			name: "429 with HTTP date",
			resp: &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Retry-After": {baseNow.Add(6 * time.Second).Format(http.TimeFormat)}},
			},
			maxJitter: -1,
			wantMin:   6 * time.Second,
			wantMax:   6 * time.Second,
		},
		{
			name: "429 missing Retry-After uses 10s default plus jitter",
			resp: &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{},
			},
			maxJitter: time.Second,
			wantMin:   10 * time.Second,
			wantMax:   11 * time.Second,
		},
		{
			name: "429 zero Retry-After uses 10s default",
			resp: &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Retry-After": {"0"}},
			},
			maxJitter: -1,
			wantMin:   10 * time.Second,
			wantMax:   10 * time.Second,
		},
		{
			name: "502 triggers base exponential backoff",
			resp: &http.Response{
				StatusCode: http.StatusBadGateway,
				Header:     http.Header{},
			},
			maxJitter: -1,
			wantMin:   200 * time.Millisecond,
			wantMax:   200 * time.Millisecond,
		},
		{
			name:      "transport error triggers exponential backoff",
			obsErr:    errConnectionReset,
			maxJitter: -1,
			wantMin:   200 * time.Millisecond,
			wantMax:   200 * time.Millisecond,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			// Deterministic 8-byte stream producing 500ms jitter when bound is 1s.
			jitterSeed := bytes.Repeat([]byte{0x01}, 32)
			gate := NewGateDefault(GateConfig{
				BaseBackoff: 200 * time.Millisecond,
				MaxBackoff:  time.Second,
				MaxJitter:   tc.maxJitter,
				Now:         func() time.Time { return baseNow },
				Rand:        bytes.NewReader(jitterSeed),
			})

			gate.Observe(DomainAPI, tc.resp, tc.obsErr)

			pause := gate.api.pauseUntil().Sub(baseNow)
			if pause < tc.wantMin || pause > tc.wantMax {
				t.Fatalf("pause = %v, want in [%v, %v]", pause, tc.wantMin, tc.wantMax)
			}

			if tc.maxJitter > 0 && pause <= tc.wantMin {
				t.Fatalf("pause = %v, want strictly greater than %v when jitter is enabled", pause, tc.wantMin)
			}
		})
	}
}

// TestGateDefaultExponentialGrowthAndReset verifies doubling backoff up to
// MaxBackoff and resetting after a 200 response.
func TestGateDefaultExponentialGrowthAndReset(t *testing.T) {

	t.Parallel()

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	gate := NewGateDefault(GateConfig{
		BaseBackoff: 100 * time.Millisecond,
		MaxBackoff:  350 * time.Millisecond,
		MaxJitter:   -1,
		Now:         func() time.Time { return now },
	})

	resp502 := &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}}
	resp200 := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}

	wantDelays := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		350 * time.Millisecond,
		350 * time.Millisecond,
	}

	for i, want := range wantDelays {
		gate.Observe(DomainStorage, resp502, nil)
		got := gate.storage.pauseUntil().Sub(now)
		if got != want {
			t.Fatalf("attempt %d: backoff = %v, want %v", i+1, got, want)
		}
	}

	// Advance clock past cooldown, observe 200, verify backoff resets to base.
	now = now.Add(time.Second)
	gate.Observe(DomainStorage, resp200, nil)
	gate.Observe(DomainStorage, resp502, nil)

	if got := gate.storage.pauseUntil().Sub(now); got != 100*time.Millisecond {
		t.Fatalf("after reset: backoff = %v, want 100ms", got)
	}
}

// TestGateDefaultConcurrencyCapAndCancel verifies per-domain slot caps and
// context cancellation while waiting for a slot.
func TestGateDefaultConcurrencyCapAndCancel(t *testing.T) {

	t.Parallel()

	gate := NewGateDefault(GateConfig{
		APICap:     2,
		StorageCap: 1,
		MaxJitter:  -1,
	})

	ctx := t.Context()

	if err := gate.Wait(ctx, DomainAPI); err != nil {
		t.Fatalf("Wait(1) error = %v", err)
	}

	if err := gate.Wait(ctx, DomainAPI); err != nil {
		t.Fatalf("Wait(2) error = %v", err)
	}

	// Third concurrent API Wait blocks until canceled.
	cancelCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	t.Cleanup(cancel)

	if err := gate.Wait(cancelCtx, DomainAPI); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait(3) error = %v, want DeadlineExceeded", err)
	}

	// Storage domain has its own independent slot pool.
	if err := gate.Wait(ctx, DomainStorage); err != nil {
		t.Fatalf("Wait(DomainStorage) error = %v", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {

		time.Sleep(10 * time.Millisecond)
		gate.Observe(DomainAPI, &http.Response{StatusCode: http.StatusOK}, nil)
	})

	if err := gate.Wait(ctx, DomainAPI); err != nil {
		t.Fatalf("Wait after Observe error = %v", err)
	}

	wg.Wait()
	gate.Observe(DomainAPI, &http.Response{StatusCode: http.StatusOK}, nil)
	gate.Observe(DomainAPI, &http.Response{StatusCode: http.StatusOK}, nil)
	gate.Observe(DomainStorage, &http.Response{StatusCode: http.StatusOK}, nil)
}

// TestProtonBoolJSON verifies ProtonBool accepts both integer 0/1 and JSON
// boolean inputs while encoding as 0/1.
func TestProtonBoolJSON(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		input   string
		want    ProtonBool
		encoded string
		wantErr bool
	}{
		{name: "integer one", input: "1", want: true, encoded: "1"},
		{name: "integer zero", input: "0", want: false, encoded: "0"},
		{name: "bool true", input: "true", want: true, encoded: "1"},
		{name: "bool false", input: "false", want: false, encoded: "0"},
		{name: "invalid value", input: "2", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var got ProtonBool
			err := json.Unmarshal([]byte(tc.input), &got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Unmarshal(%s) succeeded, want error", tc.input)
				}

				return
			}

			if err != nil {
				t.Fatalf("Unmarshal(%s): %v", tc.input, err)
			}

			if got != tc.want {
				t.Fatalf("got = %v, want %v", got, tc.want)
			}

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("Marshal(%v): %v", got, err)
			}

			if string(raw) != tc.encoded {
				t.Fatalf("Marshal(%v) = %s, want %s", got, raw, tc.encoded)
			}
		})
	}
}
