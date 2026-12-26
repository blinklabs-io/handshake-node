// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package hnsjson_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/blinklabs-io/handshake-node/hnsjson"
)

// TestResultDecodersNull checks that a JSON null decoded directly into a
// custom result decoder does not panic.
func TestResultDecodersNull(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dst  json.Unmarshaler
	}{
		{"GetTxOutSetInfoResult", &hnsjson.GetTxOutSetInfoResult{}},
		{"GetAddressInfoResult", &hnsjson.GetAddressInfoResult{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Either a clean error or a no-op is acceptable; a panic
			// is not.
			_ = json.Unmarshal([]byte("null"), test.dst)
		})
	}
}

// TestGetAddressInfoResultSparseEmbedded checks that an embedded object that
// only carries fields shadowed by the decoder does not dereference a nil
// pointer.
func TestGetAddressInfoResultSparseEmbedded(t *testing.T) {
	t.Parallel()

	for _, payload := range []string{
		`{"embedded":{}}`,
		`{"embedded":{"script":"pubkeyhash"}}`,
	} {
		t.Run(payload, func(t *testing.T) {
			t.Parallel()

			var res hnsjson.GetAddressInfoResult
			if err := json.Unmarshal([]byte(payload), &res); err != nil {
				t.Fatal(err)
			}
			if res.Embedded == nil {
				t.Fatal("expected embedded address info")
			}
		})
	}
}

// TestScanningOrFalseMalformed checks that malformed scan progress objects
// return an error instead of panicking.
func TestScanningOrFalseMalformed(t *testing.T) {
	t.Parallel()

	for _, payload := range []string{
		`{}`,
		`{"duration":1}`,
		`{"progress":0.5}`,
		`{"duration":"1","progress":0.5}`,
		`{"duration":1,"progress":null}`,
		`null`,
	} {
		t.Run(payload, func(t *testing.T) {
			t.Parallel()

			var res hnsjson.ScanningOrFalse
			if err := json.Unmarshal([]byte(payload), &res); err == nil {
				t.Fatalf("expected error, got %#v", res.Value)
			}
		})
	}

	var res hnsjson.ScanningOrFalse
	if err := json.Unmarshal([]byte(`{"duration":3,"progress":0.5}`), &res); err != nil {
		t.Fatal(err)
	}
	want := hnsjson.ScanProgress{Duration: 3, Progress: 0.5}
	if !reflect.DeepEqual(res.Value, want) {
		t.Fatalf("got %#v, want %#v", res.Value, want)
	}
}

// TestStringOrArrayRoundTrip checks that a nil slice survives a marshal and
// unmarshal round trip.
func TestStringOrArrayRoundTrip(t *testing.T) {
	t.Parallel()

	for _, in := range []hnsjson.StringOrArray{nil, {}, {"a", "b"}} {
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out hnsjson.StringOrArray
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if len(out) != len(in) {
			t.Fatalf("%s: got %v, want %v", raw, out, in)
		}
	}
}
