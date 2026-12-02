package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"time"
)

// Client performs paced, retryable HTTP requests against Proton's Drive v2
// API and block storage endpoints. Client is safe for concurrent use.
type Client struct {
	// baseURL is the trimmed API base URL without a trailing slash.
	baseURL string
	// httpClient sends raw HTTP requests.
	httpClient *http.Client
	// gate paces DomainAPI and DomainStorage attempts.
	gate GateInterface
	// appVersion is sent in x-pm-appversion on every request.
	appVersion string
	// onUnauthorized refreshes session tokens on HTTP 401 when non-nil.
	onUnauthorized func(ctx context.Context, failedToken string) (Credentials, error)
	// maxRateLimitRetries limits retries after HTTP 429.
	maxRateLimitRetries int
	// maxTransientRetries limits retries after 5xx or transport errors.
	maxTransientRetries int
	// logger records completed requests and retries.
	logger *slog.Logger

	// mu protects creds and lastDriveRequirements.
	mu sync.RWMutex
	// creds holds the current x-pm-uid and bearer access token.
	creds Credentials
	// lastDriveRequirements holds the latest x-pm-drive-requirements header.
	lastDriveRequirements string
}

const (
	// DefaultBaseURL is Proton's official production API root.
	DefaultBaseURL = "https://mail.proton.me/api"
	// protonAcceptHeader is the versioned JSON Accept header required by
	// Proton's API.
	protonAcceptHeader = "application/vnd.protonmail.v1+json"
	// headerAccept is the canonical Accept HTTP header name.
	headerAccept = "Accept"
	// headerAppVersion is the canonical x-pm-appversion header name.
	headerAppVersion = "X-Pm-Appversion"
	// headerUID is the canonical x-pm-uid header name.
	headerUID = "X-Pm-Uid"
	// headerStorageToken is the canonical pm-storage-token header name.
	//nolint:gosec // G101: HTTP header name, not a credential
	headerStorageToken = "Pm-Storage-Token"
	// headerDriveRequirements is the canonical x-pm-drive-requirements name.
	headerDriveRequirements = "X-Pm-Drive-Requirements"
	// defaultHTTPTimeout bounds individual HTTP round trips.
	defaultHTTPTimeout = 60 * time.Second
	// defaultMaxRateLimitRetries is the default retry cap for HTTP 429.
	defaultMaxRateLimitRetries = 6
	// defaultMaxTransientRetries is the default retry cap for 5xx/network
	// failures.
	defaultMaxTransientRetries = 3
	// maxJSONResponseBytes caps buffered JSON API responses at 16 MiB.
	maxJSONResponseBytes = 16 << 20
	// maxBlockResponseBytes caps buffered block downloads at 16 MiB.
	maxBlockResponseBytes = 16 << 20
	// logKeyMethod is the slog attribute key for HTTP method names.
	logKeyMethod = "method"
	// logKeyAttempt is the slog attribute key for retry attempt counts.
	logKeyAttempt = "attempt"
	// logKeyStatus is the slog attribute key for HTTP status codes.
	logKeyStatus = "status"
)

// errResponseTooLarge reports an HTTP response body exceeding the safety
// cap.
var errResponseTooLarge = errors.New("response too large")

// NewClient constructs a [Client] using cfg with defaults for zero fields.
// A nil cfg uses all defaults.
func NewClient(cfg *ClientConfig) *Client {

	var c ClientConfig
	if cfg != nil {
		c = *cfg
	}

	baseURL := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	gate := c.Gate
	if gate == nil {
		gate = NewGateDefault(GateConfig{})
	}

	appVersion := strings.TrimSpace(c.AppVersion)
	if appVersion == "" {
		appVersion = DefaultAppVersion()
	}

	logger := c.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Client{
		baseURL:             baseURL,
		httpClient:          httpClient,
		gate:                gate,
		appVersion:          appVersion,
		onUnauthorized:      c.OnUnauthorized,
		maxRateLimitRetries: positiveIntOr(c.MaxRateLimitRetries, defaultMaxRateLimitRetries),
		maxTransientRetries: positiveIntOr(c.MaxTransientRetries, defaultMaxTransientRetries),
		logger:              logger,
		creds:               c.Credentials,
	}
}

// SetCredentials replaces the session UID and bearer access token used on
// subsequent requests.
func (c *Client) SetCredentials(creds Credentials) {

	c.mu.Lock()
	c.creds = creds
	c.mu.Unlock()
}

// Credentials returns the session UID and bearer access token currently
// configured on c.
func (c *Client) Credentials() Credentials {

	c.mu.RLock()
	creds := c.creds
	c.mu.RUnlock()

	return creds
}

// LastDriveRequirements returns the most recent x-pm-drive-requirements
// response header observed by c, or an empty string if none was seen.
func (c *Client) LastDriveRequirements() string {

	c.mu.RLock()
	req := c.lastDriveRequirements
	c.mu.RUnlock()

	return req
}

// DoJSON sends a JSON API request to path (relative to the client's base
// URL) through [DomainAPI] and decodes the response into respBody when
// non-nil. Proton error responses return [*Error] or [*ConflictError].
func (c *Client) DoJSON(ctx context.Context, method, path string, reqBody, respBody any) error {

	var payload []byte
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s %s: %w", method, path, err)
		}

		payload = encoded
	}

	fullURL := c.baseURL + "/" + strings.TrimLeft(path, "/")

	headers := http.Header{
		headerAccept: {protonAcceptHeader},
	}
	if payload != nil {
		headers.Set("Content-Type", "application/json")
	}

	res, err := c.doWithRetry(
		ctx,
		DomainAPI,
		method,
		fullURL,
		headers,
		payload,
		maxJSONResponseBytes,
	)
	if err != nil {
		return err
	}

	return decodeAPIResponse(res.status, res.header, res.body, respBody)
}

// UploadBlock uploads one encrypted block to bareURL as multipart/form-data
// (part name "Block", filename "blob", application/octet-stream) with the
// pm-storage-token header, paced through [DomainStorage]. The multipart
// payload is buffered once so retries can replay it safely.
func (c *Client) UploadBlock(ctx context.Context, bareURL, token string, block []byte) error {

	payload, contentType, err := encodeBlockMultipart(block)
	if err != nil {
		return fmt.Errorf("encode block multipart: %w", err)
	}

	headers := http.Header{
		headerAccept:       {protonAcceptHeader},
		"Content-Type":     {contentType},
		headerStorageToken: {token},
	}

	res, err := c.doWithRetry(
		ctx,
		DomainStorage,
		http.MethodPost,
		bareURL,
		headers,
		payload,
		maxJSONResponseBytes,
	)
	if err != nil {
		return err
	}

	if res.status >= http.StatusBadRequest {
		return decodeAPIError(res.status, res.header, res.body)
	}

	if len(bytes.TrimSpace(res.body)) > 0 {
		return decodeAPIResponse(res.status, res.header, res.body, nil)
	}

	return nil
}

// DownloadBlock fetches one encrypted block from bareURL using
// pm-storage-token, paced through [DomainStorage].
func (c *Client) DownloadBlock(ctx context.Context, bareURL, token string) ([]byte, error) {

	headers := http.Header{
		headerStorageToken: {token},
	}

	res, err := c.doWithRetry(
		ctx,
		DomainStorage,
		http.MethodGet,
		bareURL,
		headers,
		nil,
		maxBlockResponseBytes,
	)
	if err != nil {
		return nil, err
	}

	if res.status >= http.StatusBadRequest {
		return nil, decodeAPIError(res.status, res.header, res.body)
	}

	return res.body, nil
}

// doWithRetry executes one HTTP request with pacing, 401 refresh, and
// bounded retries on 429, 5xx, and transient transport failures.
func (c *Client) doWithRetry(
	ctx context.Context,
	domain Domain,
	method string,
	fullURL string,
	baseHeaders http.Header,
	payload []byte,
	maxBytes int64,
) (httpResponse, error) {

	var rateLimitRetries, transientRetries int
	refreshed := false

	for {
		if err := c.gate.Wait(ctx, domain); err != nil {
			return httpResponse{}, fmt.Errorf("gate wait %s %s: %w", method, fullURL, err)
		}

		creds := c.Credentials()
		res, err := c.doAttempt(ctx, domain, method, fullURL, baseHeaders, creds, payload, maxBytes)
		if err != nil {
			if c.shouldRetryError(ctx, method, err, &transientRetries) {
				continue
			}

			return httpResponse{}, err
		}

		retry, refreshErr := c.shouldRetryResponse(
			ctx,
			method,
			res.status,
			creds.AccessToken,
			&refreshed,
			&rateLimitRetries,
			&transientRetries,
		)
		if refreshErr != nil {
			return httpResponse{}, refreshErr
		}

		if retry {
			continue
		}

		return res, nil
	}
}

// shouldRetryResponse handles HTTP 401 refresh, 429 rate-limit retries,
// and 5xx retries.
func (c *Client) shouldRetryResponse(
	ctx context.Context,
	method string,
	status int,
	failedToken string,
	refreshed *bool,
	rateLimitRetries *int,
	transientRetries *int,
) (bool, error) {

	if status == http.StatusUnauthorized && !*refreshed && c.onUnauthorized != nil {
		*refreshed = true
		if err := c.refreshUnauthorized(ctx, failedToken); err != nil {
			return false, err
		}

		return true, nil
	}

	return c.shouldRetryStatus(ctx, method, status, rateLimitRetries, transientRetries), nil
}

// shouldRetryError decides whether a transport failure should be retried
// and logs the retry when it will be attempted.
func (c *Client) shouldRetryError(
	ctx context.Context,
	method string,
	err error,
	transientRetries *int,
) bool {

	if ctx.Err() != nil || errors.Is(err, errResponseTooLarge) || *transientRetries >= c.maxTransientRetries {
		return false
	}

	*transientRetries++
	c.logger.WarnContext(
		ctx,
		"retried transport error",
		slog.String(logKeyMethod, method),
		slog.Int(logKeyAttempt, *transientRetries),
	)

	return true
}

// shouldRetryStatus decides whether an HTTP status (429 or 5xx) should be
// retried and logs the retry when it will be attempted.
func (c *Client) shouldRetryStatus(
	ctx context.Context,
	method string,
	status int,
	rateLimitRetries *int,
	transientRetries *int,
) bool {

	if status == http.StatusTooManyRequests && *rateLimitRetries < c.maxRateLimitRetries {
		*rateLimitRetries++
		c.logger.WarnContext(
			ctx,
			"retried rate limited request",
			slog.String(logKeyMethod, method),
			slog.Int(logKeyAttempt, *rateLimitRetries),
		)

		return true
	}

	if status >= http.StatusInternalServerError && *transientRetries < c.maxTransientRetries {
		*transientRetries++
		c.logger.WarnContext(
			ctx,
			"retried server error",
			slog.String(logKeyMethod, method),
			slog.Int(logKeyStatus, status),
			slog.Int(logKeyAttempt, *transientRetries),
		)

		return true
	}

	return false
}

// doAttempt performs a single HTTP round trip and reports its outcome to
// c.gate.Observe.
func (c *Client) doAttempt(
	ctx context.Context,
	domain Domain,
	method string,
	fullURL string,
	baseHeaders http.Header,
	creds Credentials,
	payload []byte,
	maxBytes int64,
) (httpResponse, error) {

	req, err := c.buildRequest(ctx, method, fullURL, baseHeaders, creds, payload)
	if err != nil {
		c.gate.Observe(domain, nil, err)
		return httpResponse{}, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.gate.Observe(domain, nil, err)
		return httpResponse{}, fmt.Errorf("http %s: %w", method, err)
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	_, drainErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()

	if readErr == nil && int64(len(body)) > maxBytes {
		readErr = fmt.Errorf("%w: exceeded %d bytes", errResponseTooLarge, maxBytes)
	}

	if readErr == nil && drainErr != nil {
		readErr = fmt.Errorf("drain body: %w", drainErr)
	}

	if readErr == nil && closeErr != nil {
		readErr = fmt.Errorf("close body: %w", closeErr)
	}

	c.gate.Observe(domain, resp, observeError(resp.StatusCode, body, readErr))
	c.recordDriveRequirements(resp.Header)

	if readErr != nil {
		return httpResponse{}, fmt.Errorf("read %s response: %w", method, readErr)
	}

	return httpResponse{
		body:   body,
		status: resp.StatusCode,
		header: resp.Header,
	}, nil
}

// buildRequest constructs one HTTP request with standard Proton headers.
func (c *Client) buildRequest(
	ctx context.Context,
	method string,
	fullURL string,
	baseHeaders http.Header,
	creds Credentials,
	payload []byte,
) (*http.Request, error) {

	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", method, err)
	}

	for key, vals := range baseHeaders {
		for _, v := range vals {
			req.Header.Add(key, v)
		}
	}

	req.Header.Set(headerAppVersion, c.appVersion)
	if creds.UID != "" {
		req.Header.Set(headerUID, creds.UID)
	}

	if creds.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+creds.AccessToken)
	}

	return req, nil
}

// recordDriveRequirements saves the x-pm-drive-requirements header if set.
func (c *Client) recordDriveRequirements(header http.Header) {

	if reqHeader := header.Get(headerDriveRequirements); reqHeader != "" {
		c.mu.Lock()
		c.lastDriveRequirements = reqHeader
		c.mu.Unlock()
	}
}

// refreshUnauthorized invokes the configured 401 refresh hook and stores
// the rotated credentials on c.
func (c *Client) refreshUnauthorized(ctx context.Context, failedToken string) error {

	newCreds, err := c.onUnauthorized(ctx, failedToken)
	if err != nil {
		return fmt.Errorf("refresh credentials: %w", err)
	}

	c.SetCredentials(newCreds)

	return nil
}

// encodeBlockMultipart encodes block into a replayable multipart/form-data
// byte slice matching Proton's block storage contract (part name "Block",
// filename "blob", content type application/octet-stream).
func encodeBlockMultipart(block []byte) ([]byte, string, error) {

	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)

	partHeader := make(textproto.MIMEHeader)
	partHeader.Set("Content-Disposition", `form-data; name="Block"; filename="blob"`)
	partHeader.Set("Content-Type", "application/octet-stream")

	part, err := writer.CreatePart(partHeader)
	if err != nil {
		return nil, "", fmt.Errorf("create multipart part: %w", err)
	}

	if _, err := part.Write(block); err != nil {
		return nil, "", fmt.Errorf("write block part: %w", err)
	}

	if err := writer.Close(); err != nil {
		return nil, "", fmt.Errorf("close multipart writer: %w", err)
	}

	return buf.Bytes(), writer.FormDataContentType(), nil
}

// decodeAPIResponse validates the HTTP status and Proton JSON envelope,
// returning [*ConflictError] on Code 2500, [*Error] on any other error, or
// unmarshaling body into dst on success.
func decodeAPIResponse(status int, headers http.Header, body []byte, dst any) error {

	var env envelope
	envErr := json.Unmarshal(body, &env)

	if status >= http.StatusBadRequest {
		return decodeAPIError(status, headers, body)
	}

	if envErr != nil {
		return fmt.Errorf("decode response envelope: %w", envErr)
	}

	if !env.Code.IsOK() {
		return buildAPIError(status, headers, env)
	}

	if dst == nil {
		return nil
	}

	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode response payload: %w", err)
	}

	return nil
}

// decodeAPIError constructs an [*Error] or [*ConflictError] from an error
// HTTP status and raw response body.
func decodeAPIError(status int, headers http.Header, body []byte) error {

	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		apiErr := &Error{
			Status:  status,
			Message: http.StatusText(status),
		}
		if delay, ok := ParseRetryAfter(headers.Get("Retry-After"), time.Now()); ok {
			apiErr.RetryAfter = delay
		}

		return apiErr
	}

	return buildAPIError(status, headers, env)
}

// buildAPIError builds [*Error], wrapping it in [*ConflictError] when
// env.Code is [CodeAlreadyExists] (2500).
func buildAPIError(status int, headers http.Header, env envelope) error {

	apiErr := &Error{
		Status:  status,
		Code:    env.Code,
		Message: env.Error,
		Details: env.Details,
	}

	if delay, ok := ParseRetryAfter(headers.Get("Retry-After"), time.Now()); ok {
		apiErr.RetryAfter = delay
	}

	if env.Code == CodeAlreadyExists {
		return newConflictError(apiErr)
	}

	return apiErr
}

// observeError returns readErr when non-nil, or [ErrHumanVerification] when
// an error HTTP response carries Proton Code 9001.
func observeError(status int, body []byte, readErr error) error {

	if readErr != nil {
		return readErr
	}

	if isHumanVerificationBody(status, body) {
		return ErrHumanVerification
	}

	return nil
}

// isHumanVerificationBody reports whether an error HTTP response carries
// Proton's CodeHumanVerificationRequired (9001) so gates stop immediately.
func isHumanVerificationBody(status int, body []byte) bool {

	if status < http.StatusBadRequest || len(body) == 0 {
		return false
	}

	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return false
	}

	return env.Code == CodeHumanVerificationRequired
}
