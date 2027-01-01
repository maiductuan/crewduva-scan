// SPDX-License-Identifier: AGPL-3.0-only

package api

import "encoding/json"

// PushIgnored để test gói ngoài kiểm việc lọc nhánh.
func PushIgnored(body []byte, kind, ref string) string {
	var p push
	if err := json.Unmarshal(body, &p); err != nil {
		return err.Error()
	}
	return p.ignored(kind, ref)
}
