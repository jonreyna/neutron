// Package neutron is the root of the neutron repository. It holds no code of
// its own, only repository-wide tests: TestNoDependencies fails when the
// module gains a dependency outside the Go standard library.
//
// The command is in cmd/neutron, and everything it uses lives in packages
// under internal/.
package neutron
