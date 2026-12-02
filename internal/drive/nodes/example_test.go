package nodes_test

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// ExampleStore demonstrates discovering a Drive volume, creating folders,
// resolving a path, and iterating children against an offline fake server.
func ExampleStore() {

	srv := drivetest.New(nil)
	defer srv.Close()

	_ = srv.ConfigureAccount(&drivetest.AccountConfig{
		Username: "example@proton.me",
		Password: "example-password",
	})

	ctx := context.Background()
	sess, _ := account.Login(ctx, account.LoginInput{
		Username: "example@proton.me",
		Password: func(context.Context) ([]byte, error) { return []byte("example-password"), nil },
		ClientConfig: &api.ClientConfig{
			BaseURL: srv.URL(),
		},
	})
	client := srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{UID: sess.UID, AccessToken: sess.AccessToken},
	})
	kr, _ := account.Unlock(ctx, client, sess.KeyPassphrase)

	store, _ := nodes.New(&nodes.Config{API: client, Keyrings: kr})

	docs, _ := store.Resolve(ctx, "/my-files/docs", nodes.ResolveCreate)
	if _, err := store.CreateFolder(ctx, docs.ID, "2026", time.Time{}); err != nil {
		fmt.Println("error:", err)
		return
	}

	var names []string
	for child, err := range store.Children(ctx, docs.ID) {
		if err != nil {
			fmt.Println("error:", err)
			return
		}

		names = append(names, child.Name)
	}

	slices.Sort(names)
	fmt.Println(docs.Name, names)
	// Output:
	// docs [2026]
}
