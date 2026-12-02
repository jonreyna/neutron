package drivetest

// RequestLog records headers and routing metadata for one HTTP request
// handled by [Server].
type RequestLog struct {
	// Method is the HTTP request method.
	Method string
	// Path is the request URL path.
	Path string
	// RawQuery is the raw URL query string.
	RawQuery string
	// AppVersion is the x-pm-appversion header sent by the client.
	AppVersion string
	// UID is the x-pm-uid header sent by the client.
	UID string
	// AuthHeader is the Authorization header sent by the client.
	AuthHeader string
	// StorageToken is the pm-storage-token header sent by the client.
	StorageToken string
}
