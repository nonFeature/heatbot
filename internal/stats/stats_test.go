package stats

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTakeAggregatesAndClears(t *testing.T) {
	c := New()
	c.Observe("u", "info", 2)
	c.Observe("u", "info", 3)
	c.Observe("u", "silent_timeout", 0)
	c.Observe("p", "err:ratelimit", -1)

	rows := c.Take()
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	want := map[string]Row{
		"p\x00err:ratelimit":  {Command: "p", Outcome: "err:ratelimit", Count: 1, TotalMS: 0},
		"u\x00info":           {Command: "u", Outcome: "info", Count: 2, TotalMS: 5},
		"u\x00silent_timeout": {Command: "u", Outcome: "silent_timeout", Count: 1, TotalMS: 0},
	}
	for _, row := range rows {
		if got := want[row.Command+"\x00"+row.Outcome]; got != row {
			t.Fatalf("unexpected row: %+v", row)
		}
	}
	if rows := c.Take(); len(rows) != 0 {
		t.Fatalf("second take = %+v, want empty", rows)
	}
}

func TestSessionWritesSeparateJSONLFile(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.FixedZone("test", 3*60*60))
	session, path, err := Start(t.TempDir(), now)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := session.Snapshot(now.Add(time.Minute), []Row{{Command: "u", Outcome: "info", Count: 4, TotalMS: 12}}); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := session.Close(now.Add(2*time.Minute), nil, 7); err != nil {
		t.Fatalf("close: %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read session file: %v", err)
	}
	text := string(data)
	for _, expected := range []string{`"type":"start"`, `"type":"snapshot"`, `"type":"end"`, `"cmd":"u"`, `"outcome":"info"`, `"count":4`, `"total_ms":12`, `"profiles":7`} {
		if !strings.Contains(text, expected) {
			t.Errorf("session file missing %s: %s", expected, text)
		}
	}
	if strings.Contains(text, "telegram_id") || strings.Contains(text, "query") {
		t.Fatalf("session contains user-specific fields: %s", text)
	}
}
