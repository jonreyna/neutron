package pgp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestLockSecretMatchesProtonClients checks that node keys are locked the
// way Proton's web app and official CLI lock theirs: every secret key
// packet in the golden vectors uses the same S2K usage, cipher, S2K type,
// hash and count as lockSecret.
func TestLockSecretMatchesProtonClients(t *testing.T) {

	t.Parallel()

	paths, err := filepath.Glob(filepath.Join("..", "..", "testdata", "vectors", "proton-golden", "*", "vector.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("golden vectors: %d found, err %v", len(paths), err)
	}

	for _, path := range paths {
		t.Run(filepath.Base(filepath.Dir(path)), func(t *testing.T) {

			t.Parallel()

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}

			var vec struct {
				Inputs map[string]any `json:"inputs"`
			}
			if err := json.Unmarshal(raw, &vec); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}

			for _, field := range []string{"node_key_armored", "parent_key_armored"} {
				armored, ok := vec.Inputs[field].(string)
				if !ok {
					t.Fatalf("%s: inputs.%s is missing", path, field)
				}

				k, err := ReadKey([]byte(armored))
				if err != nil {
					t.Fatalf("ReadKey: %v", err)
				}

				for _, c := range k.components() {
					s := c.Secret
					if s.Usage != lockUsage || s.Cipher != lockCipher || s.S2K.Type != lockS2KType ||
						s.S2K.Hash != lockHash || s.S2K.Count != lockCount {
						t.Errorf("key %X protection = %s, %s, %+v; lockSecret writes %s, %s, %s %s count %d",
							c.fingerprint, s.Usage, s.Cipher, s.S2K, lockUsage, lockCipher, lockS2KType, lockHash, lockCount)
					}
				}
			}
		})
	}
}
