package lock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireWaitsAndReleases(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "maint.lock")
	first, err := Acquire(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	blocked, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if second, err := Acquire(blocked, path); !errors.Is(err, context.DeadlineExceeded) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("second acquisition while locked: %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Acquire(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()

	alias := path + ".symlink"
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if file, err := Acquire(ctx, alias); err == nil {
		file.Close()
		t.Fatal("acquired lock through a symlink")
	}
}

func TestNestedRepairLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "change.lock")
	ctx, outer, e := Hold(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	inner, e := Acquire(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	inner.Close()
	wait, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if other, e := Acquire(wait, path); e == nil {
		other.Close()
		t.Fatal("nested close released outer lock")
	}
	outer.Close()
	other, e := Acquire(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	other.Close()
}
