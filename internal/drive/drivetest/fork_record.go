package drivetest

// forkRecord tracks one session fork: started by the client, approved
// when a test plays the user signing in on the account page, and pulled
// once by the client.
type forkRecord struct {
	// userCode is the code the client puts in the sign-in URL.
	userCode string
	// payload is the encrypted fork payload, set by [Server.ApproveFork].
	payload string
	// pulled is true once the client has fetched the child session.
	pulled bool
}
