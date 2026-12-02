package syncx_test

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/jonreyna/neutron/internal/syncx"
)

// ExampleSingleFlight demonstrates collapsing duplicate work for a key.
func ExampleSingleFlight() {

	var sf syncx.SingleFlight[string, string]
	v, err := sf.Do("node-1", func() (string, error) {
		return "loaded", nil
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(v)
	// Output:
	// loaded
}

// ExampleWeighted demonstrates acquiring and releasing from a byte budget.
func ExampleWeighted() {

	sem := syncx.NewWeighted(1024)
	if err := sem.Acquire(context.Background(), 256); err != nil {
		panic(err)
	}

	fmt.Println(sem.Used())
	sem.Release(256)
	fmt.Println(sem.Used())
	// Output:
	// 256
	// 0
}

// ExampleGroup demonstrates running bounded concurrent tasks with Group.
func ExampleGroup() {

	g, _ := syncx.NewGroup(context.Background())
	g.SetLimit(2)

	var total atomic.Int32
	for range 4 {
		g.Go(func() error {
			total.Add(1)

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		panic(err)
	}

	fmt.Println(total.Load())
	// Output:
	// 4
}
