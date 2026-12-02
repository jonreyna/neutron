package api

// UserInfo is the user profile returned inside GET /core/v4/users.
type UserInfo struct {
	// ID is Proton's unique user identifier.
	ID string `json:"ID"`
	// Name is the user's Proton account name.
	Name string `json:"Name"`
	// DisplayName is the user's display name.
	DisplayName string `json:"DisplayName"`
	// Email is the user's primary email address.
	Email string `json:"Email"`
	// Keys holds the user's account-level OpenPGP keys.
	Keys []AccountKeyInfo `json:"Keys"`
	// UsedSpace is the total account storage used across Proton services.
	UsedSpace int64 `json:"UsedSpace"`
	// MaxSpace is the total account storage quota in bytes.
	MaxSpace int64 `json:"MaxSpace"`
	// MaxUpload is the maximum single-file upload size in bytes.
	MaxUpload int64 `json:"MaxUpload"`
}
