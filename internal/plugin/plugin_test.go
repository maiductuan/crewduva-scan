// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"testing"
	"testing/fstest"
)

func TestRejectsUnpinnedAndUnknownFields(t *testing.T) {
	for name, body := range map[string]string{
		"không ghim":    `{"id":"x-y","name":"n","license":"MIT","target":"source","mode":"passive","category":"sca","image":"alpine:latest","network":"none","timeoutSeconds":9,"output":{"format":"sarif"}}`,
		"giấy phép GPL": `{"id":"x-y","name":"n","license":"GPL-3.0","target":"source","mode":"passive","category":"sca","image":"a@sha256:0000000000000000000000000000000000000000000000000000000000000000","network":"none","timeoutSeconds":9,"output":{"format":"sarif"}}`,
		"trường lạ":     `{"id":"x-y","privileged":true}`,
	} {
		if _, err := LoadFS(fstest.MapFS{"a.json": {Data: []byte(body)}}); err == nil {
			t.Errorf("%s: phải từ chối", name)
		}
	}
}
