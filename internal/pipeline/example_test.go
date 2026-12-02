package pipeline_test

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
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// ExampleRunner demonstrates running one sync pass from a local directory to
// an offline fake Proton Drive server.
func ExampleRunner() {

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
	ns, _ := nodes.New(&nodes.Config{API: client, Keyrings: kr})
	up, _ := upload.New(&upload.Config{API: client, Nodes: ns, Tool: "example"})

	tmp, _ := os.MkdirTemp("", "neutron-pipeline-example-*")
	defer func() { _ = os.RemoveAll(tmp) }()

	src := filepath.Join(tmp, "src")
	_ = os.MkdirAll(src, 0o750)
	_ = os.WriteFile(filepath.Join(src, "hello.txt"), []byte("hello"), 0o600)

	st, _ := store.Open(filepath.Join(tmp, "state"))
	defer func() { _ = st.Close() }()

	sc, _ := walk.New(src, nil)
	r, _ := pipeline.New(&pipeline.Config{
		Source:  src,
		Dest:    "/my-files/example",
		Scanner: sc,
		Store:   st,
		Backend: pipeline.NewDriveBackend(ns, up, nil),
	})

	sum, err := r.Run(ctx)
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(sum.FilesUploaded, sum.FilesFailed)
	// Output:
	// 1 0
}
