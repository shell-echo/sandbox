package instance

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestExecRequestEnvValidationAndSorting(t *testing.T) {
	req := ExecRequest{
		Command: "echo $FOO",
		Cwd:     "/mnt/user-data/workspace",
		Env: map[string]string{
			"Z_KEY":  "last",
			"A_KEY":  "first with spaces $1",
			"_UNDER": "",
		},
		TimeoutSeconds: 15,
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	want := []string{"A_KEY=first with spaces $1", "Z_KEY=last", "_UNDER="}
	if got := req.SortedEnv(); !slices.Equal(got, want) {
		t.Fatalf("SortedEnv() = %v, want %v", got, want)
	}
}

func TestExecRequestEnvRejectsInvalidInputs(t *testing.T) {
	tooMany := make(map[string]string, MaxExecEnvVars+1)
	for i := 0; i <= MaxExecEnvVars; i++ {
		tooMany[fmt.Sprintf("K_%d", i)] = "v"
	}

	tooBigTotal := map[string]string{
		"A": strings.Repeat("a", MaxExecEnvValueBytes),
		"B": strings.Repeat("b", MaxExecEnvValueBytes),
		"C": strings.Repeat("c", MaxExecEnvValueBytes),
		"D": strings.Repeat("d", MaxExecEnvValueBytes),
		"E": "overflow",
	}

	cases := []struct {
		name string
		env  map[string]string
	}{
		{name: "empty key", env: map[string]string{"": "x"}},
		{name: "leading digit", env: map[string]string{"1KEY": "x"}},
		{name: "hyphen in key", env: map[string]string{"BAD-KEY": "x"}},
		{name: "shell metachar in key", env: map[string]string{"KEY;id": "x"}},
		{name: "equals in key", env: map[string]string{"KEY=VAL": "x"}},
		{name: "oversized key", env: map[string]string{strings.Repeat("K", MaxExecEnvKeyBytes+1): "x"}},
		{name: "nul in value", env: map[string]string{"OK": "a\x00b"}},
		{name: "oversized value", env: map[string]string{"OK": strings.Repeat("x", MaxExecEnvValueBytes+1)}},
		{name: "too many vars", env: tooMany},
		{name: "total bytes exceeded", env: tooBigTotal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := ExecRequest{Command: "true", Env: tc.env}
			err := req.Validate()
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("Validate() = %v, want ErrInvalidSpec", err)
			}
		})
	}
}
