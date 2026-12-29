package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type geoipAnswers func(*http.Request) (*http.Response, error)

func (f geoipAnswers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// countryDatabase is as large as the updater wants one: every IPv4 /14 and
// 8000::/1, all of them in DE.
func countryDatabase() []byte {
	text := func(s string) []byte { return append([]byte{byte(2<<5 | len(s))}, s...) }
	number := func(v uint32) []byte { return append([]byte{6<<5 | 4}, binary.BigEndian.AppendUint32(nil, v)...) }
	const ipv4, leaves = 96, 1<<14 - 1 // the node of ::/96 and the size of the tree under it
	const nodes = ipv4 + leaves
	const empty, found = nodes, nodes + 16
	out := []byte{}
	node := func(children ...int) {
		for _, v := range children {
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	node(1, found)
	for i := 1; i < ipv4; i++ {
		node(i+1, empty)
	}
	for i := range leaves {
		if left := 2*i + 1; left < leaves {
			node(ipv4+left, ipv4+left+1)
		} else {
			node(found, found)
		}
	}
	return slices.Concat(out, make([]byte, 16),
		[]byte{7<<5 | 1}, text("country"), []byte{7<<5 | 1}, text("iso_code"), text("DE"), geoipMMDBMarker,
		[]byte{7<<5 | 5}, text("node_count"), number(nodes), text("record_size"), number(24), text("ip_version"), number(6),
		text("build_epoch"), number(1700000000), text("database_type"), text("DBIP-Country-Lite"))
}

// A change of a site takes the database that is there: a new month or a dead
// download server is the update timer's business.
func TestAConfigurationChangeReusesTheInstalledDatabase(t *testing.T) {
	lookup, transport := geoipLookupIP, geoipHTTPTransport
	t.Cleanup(func() { geoipLookupIP, geoipHTTPTransport = lookup, transport })
	geoipLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	database, asked := countryDatabase(), 0
	alive := true
	geoipHTTPTransport = geoipAnswers(func(r *http.Request) (*http.Response, error) {
		asked++
		if !alive {
			return nil, errors.New("no way out")
		}
		var body bytes.Buffer
		zw := gzip.NewWriter(&body)
		_, _ = zw.Write(database)
		_ = zw.Close()
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Body: io.NopCloser(&body), Request: r}, nil
	})
	dir := t.TempDir()
	month := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	run := func(args GeoIPArgs) string {
		t.Helper()
		var out bytes.Buffer
		args.Directory, args.BaseURL, args.Out = dir, "https://example.com", &out
		args.Now = func() time.Time { return month }
		if err := args.update(false); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		return out.String()
	}
	run(GeoIPArgs{})
	if asked != 1 {
		t.Fatalf("the first run asked %d times", asked)
	}

	month = month.AddDate(0, 1, 0)
	alive = false
	guard := t.TempDir()
	state := filepath.Join(guard, "transaction.json")
	if err := os.WriteFile(state, []byte(`{"version":1,"transaction_id":"tx","state":"prepared"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, countries := range [][]string{nil, {"DE"}} {
		out := run(GeoIPArgs{TransactionState: state, TransactionID: "tx", Countries: countries, SkipReload: true})
		if asked != 1 {
			t.Fatalf("a configuration change went for a newer month:\n%s", out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "current", "DE.cidr")); err != nil {
		t.Fatalf("the new country is not in the release: %v", err)
	}

	// The timer still does.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	alive = true
	if out := run(GeoIPArgs{Countries: []string{"DE"}}); asked != 2 || !strings.Contains(out, "2026-02") {
		t.Fatalf("the timer asked %d times:\n%s", asked, out)
	}
}
