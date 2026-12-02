package api

// Code is a Proton API application-level status code carried in the JSON
// response body's Code field.
type Code int

const (
	// CodeOK reports a successful response.
	CodeOK Code = 1000
	// CodeOKMany reports a multi-item response whose per-item results carry
	// their own codes.
	CodeOKMany Code = 1001
	// CodeOKAsync reports an accepted asynchronous operation.
	CodeOKAsync Code = 1002

	// CodeInvalidRequirements reports an out-of-sync or unmet precondition.
	CodeInvalidRequirements Code = 2000
	// CodeInvalidValue reports a rejected request field or payload.
	CodeInvalidValue Code = 2001
	// CodeNotEnoughPermissions reports insufficient permissions on a node.
	CodeNotEnoughPermissions Code = 2011
	// CodeUnprocessableEntity reports an invalid field such as an oversized
	// XAttr payload.
	CodeUnprocessableEntity Code = 2024
	// CodeAlreadyExists reports a same-name or existing-draft conflict.
	CodeAlreadyExists Code = 2500
	// CodeNotExists reports a missing link, revision, or parent folder.
	CodeNotExists Code = 2501

	// CodeAppVersionMissing reports a missing x-pm-appversion header.
	CodeAppVersionMissing Code = 5001
	// CodeAppVersionBad reports an unrecognized or blocked app version.
	CodeAppVersionBad Code = 5003
	// CodePasswordWrong reports an incorrect login password.
	CodePasswordWrong Code = 8002
	// CodeHumanVerificationRequired reports a CAPTCHA or abuse challenge.
	CodeHumanVerificationRequired Code = 9001
	// CodePaidPlanRequired reports a feature unavailable on the current plan.
	CodePaidPlanRequired Code = 10004
	// CodeRefreshTokenInvalid reports an expired or revoked refresh token.
	CodeRefreshTokenInvalid Code = 10013

	// CodeInsufficientQuota reports an account storage quota exhaustion.
	CodeInsufficientQuota Code = 200001
	// CodeInsufficientSpace reports insufficient free space for an upload.
	CodeInsufficientSpace Code = 200002
	// CodeMaxFileSizeFreeUser reports a file size over the free-plan cap.
	CodeMaxFileSizeFreeUser Code = 200003
	// CodeInsufficientVolumeQuota reports an exhausted Drive volume quota.
	CodeInsufficientVolumeQuota Code = 200100
)

// IsOK reports whether c indicates a successful Proton API response.
func (c Code) IsOK() bool {
	return c == CodeOK || c == CodeOKMany || c == CodeOKAsync
}

// IsQuota reports whether c indicates a storage or volume quota failure.
func (c Code) IsQuota() bool {

	switch c {
	case CodeInsufficientQuota,
		CodeInsufficientSpace,
		CodeMaxFileSizeFreeUser,
		CodeInsufficientVolumeQuota:
		return true
	case CodeOK,
		CodeOKMany,
		CodeOKAsync,
		CodeInvalidRequirements,
		CodeInvalidValue,
		CodeNotEnoughPermissions,
		CodeUnprocessableEntity,
		CodeAlreadyExists,
		CodeNotExists,
		CodeAppVersionMissing,
		CodeAppVersionBad,
		CodePasswordWrong,
		CodeHumanVerificationRequired,
		CodePaidPlanRequired,
		CodeRefreshTokenInvalid:
		return false
	default:
		return false
	}
}
