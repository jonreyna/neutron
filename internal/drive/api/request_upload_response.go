package api

// RequestUploadResponse is the response from POST /drive/blocks.
type RequestUploadResponse struct {
	// UploadLinks holds one storage upload link per requested block.
	UploadLinks []BlockUploadLink `json:"UploadLinks"`
}
