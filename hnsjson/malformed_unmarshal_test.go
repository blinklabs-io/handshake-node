// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package hnsjson_test

import (
	"encoding/json"
	"testing"

	"github.com/blinklabs-io/handshake-node/hnsjson"
)

// TestNullRequestUnmarshal checks that a null RPC frame cannot panic.
func TestNullRequestUnmarshal(t *testing.T) {
	t.Parallel()

	var request hnsjson.Request
	if err := json.Unmarshal([]byte("null"), &request); err != nil {
		t.Fatal(err)
	}
	if request.Method != "" {
		t.Fatalf("unexpected method after null request: %q", request.Method)
	}
}

// TestInvalidScriptPubKeyAddress checks malformed registered RPC parameters.
func TestInvalidScriptPubKeyAddress(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"{}", `{"address":null}`, `{"address":4}`} {
		t.Run(address, func(t *testing.T) {
			t.Parallel()

			request := &hnsjson.Request{
				Method: "importmulti",
				Params: []json.RawMessage{json.RawMessage(
					`[{"scriptPubKey":` + address + `}]`,
				)},
			}
			if _, err := hnsjson.UnmarshalCmd(request); err == nil {
				t.Fatal("expected invalid scriptPubKey address error")
			}
		})
	}
}

// TestNullTemplateRequestUnmarshal checks direct decoding of a null request.
func TestNullTemplateRequestUnmarshal(t *testing.T) {
	t.Parallel()

	var request hnsjson.TemplateRequest
	if err := request.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatal(err)
	}
}
