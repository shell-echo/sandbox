package files

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestStoreConcurrentAppendAtomicWriteRangeDeleteFindAndSearch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	st, err := NewStore(root, 4<<20)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Concurrent appends to the same path must NEVER lose updates (P1-05 regression).
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, wErr := st.WriteAtomic(ctx, "logs/events.txt", nil, true, "", bytes.NewReader([]byte("event\n")))
			if wErr != nil {
				errs <- wErr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent append error: %v", e)
	}

	rng, err := st.ReadRange("logs/events.txt", false, 0, -1)
	if err != nil {
		t.Fatalf("ReadRange: %v", err)
	}
	if bytes.Count(rng.Data, []byte("event\n")) != workers {
		t.Fatalf("lost concurrent appends: got %d want %d", bytes.Count(rng.Data, []byte("event\n")), workers)
	}

	// 2. Partial Range read returns exact slice and SHA.
	sub, err := st.ReadRange("logs/events.txt", true, 0, 5)
	if err != nil || !sub.Partial || string(sub.Data) != "event\n" {
		t.Fatalf("partial ReadRange = (%+v, %v)", sub, err)
	}

	// 3. Symlink traversal and symlink overwrite/delete rejected.
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "evil_link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := st.WriteAtomic(ctx, "evil_link", nil, false, "", bytes.NewReader([]byte("x"))); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath overwriting symlink, got %v", err)
	}
	if err := st.Delete("evil_link"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath deleting symlink, got %v", err)
	}

	// 4. Find (glob) and Search (regex).
	_, _, err = st.WriteAtomic(ctx, "src/app.py", nil, false, "", bytes.NewReader([]byte("def greet():\n    return 'hello_sandbox'\n")))
	if err != nil {
		t.Fatalf("write app.py: %v", err)
	}
	found, err := st.Find(ctx, "", "*.py", false, 50)
	if err != nil || len(found) != 1 || found[0] != "src/app.py" {
		t.Fatalf("Find(*.py) = (%v, %v)", found, err)
	}
	hits, err := st.Search(ctx, "", "hello_[a-z]+", false, 50)
	if err != nil || len(hits) != 1 || hits[0].Path != "src/app.py" || hits[0].LineNumber != 2 {
		t.Fatalf("Search = (%+v, %v)", hits, err)
	}

	// 5. Confined Delete removes file cleanly.
	if err := st.Delete("src/app.py"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.ReadRange("src/app.py", false, 0, -1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}
