// fuzz_prometheus_expfmt_test.go — verifies the SECONDARY (lower-severity)
// class from the prometheus/client_golang review pass: even if a label value
// somewhere ever carried attacker-controlled bytes, can it corrupt the
// Prometheus text exposition format itself (breaking the scrape response for
// every other metric on the same /metrics endpoint, or letting a value
// escape its own line)?
//
// Keyorix (server/middleware/metrics.go, server/middleware/scheduler_metrics.go,
// server/grpc/interceptors/prometheus.go) never constructs exposition text by
// hand — every metric goes through promauto/prometheus.NewRegistry +
// promhttp.HandlerFor, which internally calls prometheus/common/expfmt. So
// this question is purely about the LIBRARY's own escaping correctness, not
// about anything keyorix does — this fuzz target exercises
// github.com/prometheus/client_golang v1.24.1 (Registry.Gather) and
// github.com/prometheus/common v0.70.1 (expfmt.Encoder / expfmt.TextParser)
// directly, at their real API boundary, with no keyorix code involved.
//
// Read the library source before assuming this holds (github.com/prometheus/
// common@v0.70.1/expfmt/text_create.go:461-471): label values are run through
// a strings.Replacer that escapes backslash -> \\ and newline -> \n (and,
// when double-quoted, '"' -> \" too) before being written between the
// exposition format's quotes. This target checks that property holds by
// actual round-trip: encode an arbitrary label value, then re-PARSE the
// encoder's own output with expfmt.TextParser, and assert the recovered
// label value is byte-identical to what was sent in. A mismatch, a parse
// error, or a line the value manages to break out of would all indicate the
// library's escaping is broken for that input.
package libsfuzz

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func FuzzPrometheusExpositionLabelValueEscaping(f *testing.F) {
	seeds := []string{
		"",
		"plain-value",
		`has\backslash`,
		`has"doublequote`,
		"has\nnewline",
		"has\r\nCRLF",
		"has\ttab",
		"has\x00NUL",
		"unicode-✓-😀-日本語",
		"trailing-backslash\\",
		"# looks like a comment line\nHELP fake 1\n",
		strings.Repeat("A", 8192), // long value
		strings.Repeat(`\`, 200),  // many consecutive backslashes
	}
	for _, s := range seeds {
		f.Add(s)
	}

	const metricName = "fuzz_label_value_escaping_total"

	f.Fuzz(func(t *testing.T, labelValue string) {
		// Go's fuzz mutator can generate strings that are not valid UTF-8; every
		// real keyorix label value (method enum, chi route pattern, "unmatched",
		// "other") is always valid UTF-8, so an invalid-UTF-8 input is outside
		// this property's threat model, not part of the escaping question this
		// target checks. Confirmed separately (value.go:260, newExemplar) that
		// client_golang itself validates UTF-8 for exemplar label values but not
		// for plain WithLabelValues — that asymmetry is a client_golang library
		// nuance orthogonal to keyorix's own usage, out of scope here.
		if !utf8.ValidString(labelValue) {
			t.Skip("input not valid UTF-8; outside this property's scope")
		}

		reg := prometheus.NewRegistry()
		c := prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricName,
			Help: "fuzz target metric for exposition-format label escaping",
		}, []string{"v"})
		if err := reg.Register(c); err != nil {
			t.Fatalf("Register: %v", err)
		}
		c.WithLabelValues(labelValue).Inc()

		mfs, err := reg.Gather()
		if err != nil {
			t.Fatalf("Gather: %v", err)
		}

		var buf bytes.Buffer
		enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
		for _, mf := range mfs {
			if err := enc.Encode(mf); err != nil {
				t.Fatalf("Encode failed for label value %q: %v", labelValue, err)
			}
		}
		encoded := buf.String()

		// Round-trip: the exposition text must itself parse back cleanly with
		// the library's own text parser. TextParser's zero value is documented
		// invalid ("TextParser instances must be created with NewTextParser");
		// model.LegacyValidation matches what the encode side hardcodes for
		// metric-name validation (text_create.go:513-514: writeName always
		// calls model.LegacyValidation.IsValidMetricName, regardless of any
		// scheme option), so the round-trip uses the same scheme on both ends.
		parser := expfmt.NewTextParser(model.LegacyValidation)
		parsed, err := parser.TextToMetricFamilies(strings.NewReader(encoded))
		if err != nil {
			t.Fatalf("re-parsing encoder output failed for label value %q: %v\n--- exposition text ---\n%s",
				labelValue, err, encoded)
		}

		mf, ok := parsed[metricName]
		if !ok {
			t.Fatalf("round-tripped output missing metric family %q for label value %q\n--- exposition text ---\n%s",
				metricName, labelValue, encoded)
		}
		if len(mf.Metric) != 1 {
			t.Fatalf("expected exactly 1 metric after round-trip for label value %q, got %d\n--- exposition text ---\n%s",
				labelValue, len(mf.Metric), encoded)
		}
		labels := mf.Metric[0].GetLabel()
		if len(labels) != 1 {
			t.Fatalf("expected exactly 1 label after round-trip for label value %q, got %d", labelValue, len(labels))
		}
		if got := labels[0].GetValue(); got != labelValue {
			t.Fatalf("label value corrupted by encode/parse round-trip: sent %q, got back %q\n--- exposition text ---\n%s",
				labelValue, got, encoded)
		}
		if mf.Metric[0].GetCounter().GetValue() != 1 {
			t.Fatalf("counter value corrupted by round-trip for label value %q: got %v",
				labelValue, mf.Metric[0].GetCounter().GetValue())
		}
	})
}
