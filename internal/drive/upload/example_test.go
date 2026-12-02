package upload_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// ExampleClient_Upload uploads a small file and then a new revision of it to
// an offline fake Drive server.
func ExampleClient_Upload() {

	srv := drivetest.New(nil)
	defer srv.Close()

	_ = srv.ConfigureAccount(&drivetest.AccountConfig{
		Username: "example@proton.me",
		Password: "example-password",
	})

	ctx := context.Background()
	sess, _ := account.Login(ctx, account.LoginInput{
		Username:     "example@proton.me",
		Password:     func(context.Context) ([]byte, error) { return []byte("example-password"), nil },
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	client := srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{UID: sess.UID, AccessToken: sess.AccessToken},
	})
	kr, _ := account.Unlock(ctx, client, sess.KeyPassphrase)
	store, _ := nodes.New(&nodes.Config{API: client, Keyrings: kr})
	up, _ := upload.New(&upload.Config{API: client, Nodes: store, Tool: "neutron@dev"})

	dir, _ := os.MkdirTemp("", "upload-example")
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(path, []byte("hello, drive\n"), 0o600)
	f, _ := os.Open(path)
	defer f.Close()

	docs, _ := store.Resolve(ctx, "/my-files/docs", nodes.ResolveCreate)
	res, err := up.Upload(ctx, docs.ID, "notes.txt", f, &upload.Options{MIMEType: "text/plain"})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(res.Node.Name, res.Size, res.Blocks, res.SHA1)

	_ = os.WriteFile(path, []byte("hello again\n"), 0o600)
	rev, err := up.UploadRevision(ctx, res.Node.ID, f, nil)
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(rev.Node.ID == res.Node.ID, rev.RevisionID != res.RevisionID, rev.Size)
	// Output:
	// notes.txt 13 1 acbb72533495363531eedc0f9b36ba48b9987db4
	// true true 12
}
