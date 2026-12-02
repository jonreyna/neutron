package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testCleartextVectors checks each cleartext vector's message with its
// key and compares the text, or the error, with the vector's.
func testCleartextVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "cleartext") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in struct {
					Key       string `json:"key"`
					Cleartext string `json:"cleartext"`
				}
				want struct {
					Text  string `json:"text"`
					Error string `json:"error"`
				}
			)

			v.Decode(t, &in, &want)

			text, err := impl.VerifyCleartext([]byte(in.Key), []byte(in.Cleartext))
			checkError(t, "VerifyCleartext()", err, want.Error)

			if want.Error == "" && string(text) != want.Text {
				t.Errorf("text = %q, want %q", text, want.Text)
			}
		})
	}
}
