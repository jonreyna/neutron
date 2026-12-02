package pace_test

import (
	"context"
	"fmt"
	"net/http"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/pace"
)

// ExampleGate demonstrates acquiring and observing a paced request slot.
func ExampleGate() {

	gate := pace.NewGate(nil)
	ctx := context.Background()

	if err := gate.Wait(ctx, api.DomainAPI); err != nil {
		fmt.Println("error:", err)
		return
	}

	gate.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusOK}, nil)
	fmt.Println(gate.Limit(api.DomainAPI), gate.Stats(api.DomainAPI).Completed)
	// Output:
	// 12 1
}

// ExampleBufferPool demonstrates leasing and releasing a size-classed buffer.
func ExampleBufferPool() {

	pool := pace.NewBufferPool()
	buf := pool.Get(4096)
	defer buf.Release()

	fmt.Println(len(buf.Bytes()), buf.Cap())
	// Output:
	// 4096 4096
}
