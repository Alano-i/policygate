package kernelcaps

import (
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestPoolIntersection(t *testing.T) {
	primary := api.M{"detected_version": "1.14.0", "tags_known": true, "tags": []string{"with_quic", "with_utls"}}
	other := api.M{"detected_version": "1.12.1", "tags_known": true, "tags": []string{"with_utls"}}
	result := intersect(primary, other)
	if result["detected_version"] != "1.12.1" || len(api.Strings(result["tags"])) != 1 || api.Strings(result["tags"])[0] != "with_utls" || len(api.Strings(primary["tags"])) != 2 {
		t.Fatal(result)
	}
}
