package api

import "fmt"

// LinkType identifies the kind of Proton Drive link.
type LinkType int

const (
	// LinkTypeFolder is a Drive folder.
	LinkTypeFolder LinkType = 1
	// LinkTypeFile is a Drive file.
	LinkTypeFile LinkType = 2
	// LinkTypeAlbum is a Drive Photos album.
	LinkTypeAlbum LinkType = 3
)

// String returns the link type name for logs and error messages.
func (t LinkType) String() string {

	switch t {
	case LinkTypeFolder:
		return "folder"
	case LinkTypeFile:
		return "file"
	case LinkTypeAlbum:
		return "album"
	default:
		return fmt.Sprintf("link_type(%d)", t)
	}
}
