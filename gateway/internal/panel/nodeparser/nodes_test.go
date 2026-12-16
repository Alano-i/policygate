package nodeparser

import (
	"path/filepath"
	"slices"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func TestRecordsKeepHistoricalNamesAndMatchPublishedTags(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &api.State{PolicyStore: st}
	write := func(file, data string) {
		t.Helper()
		if e := store.AtomicWrite(filepath.Join(st.SecretsDir, file), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	write("nodes.json", `{"nodes":[
		{"outbound":{"tag":"edge"}},
		{"enabled":false,"outbound":{"tag":"edge #2"},"tags":["historical"]},
		{"outbound":{"tag":"edge"},"tier":"premium"}
	]}`)
	write("subscriptions.json", `{"subscriptions":[{"id":"feed","name":"Demo Feed","tier":"invalid","tags":["extra","extra"]}]}`)
	write(Cache("feed"), `[{"tag":"edge"},{"tag":"via","detour":"edge"}]`)
	records := Records(s)
	if len(records) != 5 || records[1]["enabled"] != false || !slices.Equal(api.Strings(records[1]["tags"]), []string{"historical"}) {
		t.Fatal("missing disabled record")
	}
	for i, tag := range []string{"edge", "edge #2", "edge #2", "edge #3", "via"} {
		if api.Obj(records[i]["outbound"])["tag"] != tag {
			t.Fatalf("record %d expected %q", i, tag)
		}
	}
	if records[3]["tier"] != "bulk" || !slices.Equal(api.Strings(records[3]["tags"]), []string{"sub:demo-feed", "extra"}) {
		t.Fatal("unexpected subscription metadata")
	}
	out, err := Snapshot(s)
	if err != nil || len(out) != 4 || out[3]["detour"] != "edge #3" {
		t.Fatal("published detour mismatch", err)
	}
	for i, tag := range []string{"edge", "edge #2", "edge #3", "via"} {
		if out[i]["tag"] != tag {
			t.Fatalf("published outbound %d expected %q", i, tag)
		}
	}
	write(Cache("feed"), "{")
	if len(Records(s)) != 3 {
		t.Fatal("damaged cache discarded manual labels")
	}
	if out, err := Snapshot(s); err == nil || out != nil {
		t.Fatal("damaged cache allowed partial publish")
	}
}
