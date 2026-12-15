package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/shell-echo/sandbox-e2e/internal/lock"
	"github.com/shell-echo/sandbox-e2e/internal/orchestrator"
)

func main() {
	check := flag.Bool("check", false, "verify the locked Provider checkout and exit")
	providerRoot := flag.String("provider-root", "..", "parent sandbox checkout")
	evidenceRoot := flag.String("evidence-root", "evidence", "ignored Browser evidence output root")
	flag.Parse()
	provider, err := filepath.Abs(*providerRoot)
	if err == nil {
		err = lock.Verify(provider)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *check {
		fmt.Printf("provider=%s contract=%s tree=%s %s\n",
			lock.ProviderCommit, lock.ContractRevision, lock.ContractTree, lock.SuiteCheckSummary(false, false))
		return
	}
	moduleRoot, err := filepath.Abs(".")
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	result, err := orchestrator.RunBrowser(ctx, orchestrator.Options{
		ModuleRoot: moduleRoot, ProviderRoot: provider, EvidenceRoot: *evidenceRoot,
	})
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("evidence=%s image=%s initial_scenarios=%d resume_scenarios=%d\n", result.EvidenceDirectory, result.RuntimeImage, result.InitialScenarios, result.ResumeScenarios)
}
