package mongoscramwave1

import "testing"

// TestHostileServerCalibration proves the stub and the oracle both work:
//
//   - green: an honest server script (correct nonce extension, iterations,
//     signature) authenticates, and the stub records proved=true — so the
//     independent signature computation agrees with the real client;
//   - red-capable: each dishonest script is rejected by the driver today, and
//     for each one the stub records proved=false — so if the driver ever
//     accepted it, the CRITICAL check in the fuzz target would fire.
func TestHostileServerCalibration(t *testing.T) {
	salt := []byte("0123456789abcdef")
	honest, _ := planFrom(0, "srvnonce", salt, 0, "", 0, "", 0)
	authErr, proved, err := runAuth(honest)
	if err != nil {
		t.Fatal(err)
	}
	if authErr != nil || !proved {
		t.Fatalf("honest server must authenticate and be marked proved: authErr=%v proved=%v", authErr, proved)
	}

	dishonest := map[string]plan{}
	dishonest["forged signature"], _ = planFrom(0, "srvnonce", salt, 1, "", 1, "forged", 0)
	dishonest["error final"], _ = planFrom(0, "srvnonce", salt, 2, "", 2, "nope", 0)
	dishonest["empty final, extra round"], _ = planFrom(0, "srvnonce", salt, 3, "", 3, "", flagExtraRound)
	dishonest["nonce not extended"], _ = planFrom(0, "srvnonce", salt, 0, "", 0, "", flagNoNonceExtend)
	dishonest["too few iterations"], _ = planFrom(2, "", salt, 0, "r=x,s=c2FsdA==,i=1", 1, "x", 0)
	for name, p := range dishonest {
		authErr, proved, err := runAuth(p)
		if err != nil {
			t.Fatal(err)
		}
		if proved {
			t.Errorf("%s: stub marked a dishonest server as proved (oracle would be blind)", name)
		}
		if authErr == nil {
			t.Errorf("%s: CRITICAL: driver accepted a server that never proved the key", name)
		}
	}
}
