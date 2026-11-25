package reference

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFilePattern(t *testing.T) {
	data, err := os.ReadFile("file-pattern.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Pattern string
		Name    string
		Unix    string
		Windows string
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}

	for _, fixture := range fixtures {
		expected := fixture.Unix
		if runtime.GOOS == "windows" {
			expected = fixture.Windows
		}
		matched, err := filepath.Match(fixture.Pattern, fixture.Name)
		result := "miss"
		switch {
		case errors.Is(err, filepath.ErrBadPattern):
			result = "bad"
		case err != nil:
			t.Fatal(err)
		case matched:
			result = "match"
		}
		if result != expected {
			t.Errorf("Match(%q, %q) = %s, want %s", fixture.Pattern, fixture.Name, result, expected)
		}
	}
}
