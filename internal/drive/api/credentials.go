package api

// Credentials holds the Proton session headers attached to authenticated
// API requests.
type Credentials struct {
	// UID is the session identifier sent in x-pm-uid.
	UID string
	// AccessToken is the bearer token sent in Authorization.
	AccessToken string
}
