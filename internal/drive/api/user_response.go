package api

// UserResponse is the response body for GET /core/v4/users.
type UserResponse struct {
	// User is the authenticated user's profile and account keys.
	User UserInfo `json:"User"`
}
