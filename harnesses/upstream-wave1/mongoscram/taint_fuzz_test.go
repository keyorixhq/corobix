package mongoscramwave1

// Input-to-sink taint harness (harnesses/fuzzguard/taint) for the MongoDB
// driver's connection-string handling. The fuzz input picks an option name
// from a vocabulary mined mechanically from the driver sources
// (testdata/taint-keys.txt, taintdict) and the marker is its value; the URI is
// applied, a client is created and pinged against a closed local port.
// Pre-registered contract: NONE of the options may reach a file, command or
// query. The driver documents tlsCAFile and friends as file paths, so path
// flows from those options are expected to appear and will be classified
// ALLOWED-BY-DESIGN in the report (the application must validate the URI first,
// as Keyorix does since PR #3952); the value of the harness is the full list.

import (
	"context"
	_ "embed"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"fuzzcorpus/fuzzguard/taint"
)

//go:embed testdata/taint-keys.txt
var taintKeysRaw string

var taintKeys = strings.Fields(taintKeysRaw)

func FuzzTaintMongoURI(f *testing.F) {
	f.Add(uint16(0), "a")
	taint.Allow(taint.Rule{Class: taint.Host, Why: "seed host option names a server"})
	if os.Getenv("TAINT_POSTHOC_ALLOW") == "1" {
		// POST-HOC (added after the first run showed the documented tls*File
		// options being read by ApplyURI): continue the run to look for any other
		// flow. Reported separately from the pre-registered contract.
		taint.Allow(taint.Rule{Class: taint.Path, Frame: "mongo/options.setURIOpts", Why: "POST-HOC: documented TLS file options read in ApplyURI"})
	}
	f.Fuzz(func(t *testing.T, keyIdx uint16, extra string) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		key := taintKeys[int(keyIdx)%len(taintKeys)]
		uri := "mongodb://u:p@127.0.0.1:1/db?serverSelectionTimeoutMS=50&" + key + "=" + taint.Marker()
		func() {
			defer func() { _ = recover() }()
			c, err := mongo.Connect(options.Client().ApplyURI(uri))
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			_ = c.Ping(ctx, nil)
			_ = c.Disconnect(context.Background())
		}()
	})
}
