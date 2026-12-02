package drive

import (
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// ErrNotFound reports a missing Drive node or revision (Code 2501).
var ErrNotFound = api.ErrNotFound

// ErrQuotaExceeded reports an exhausted Drive or account storage quota.
var ErrQuotaExceeded = api.ErrQuotaExceeded

// ErrHumanVerification reports a Proton CAPTCHA or human verification gate.
var ErrHumanVerification = api.ErrHumanVerification

// ErrCursorExpired reports an expired Drive events cursor requiring a full
// refresh.
var ErrCursorExpired = api.ErrCursorExpired

// ErrFileChanged reports that a local file's size or modification time
// changed while it was being read for upload.
var ErrFileChanged = upload.ErrFileChanged
