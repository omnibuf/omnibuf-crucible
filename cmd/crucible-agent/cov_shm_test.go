package main

import (
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestCovShmAndTracker(t *testing.T) {
	shm, err := newCovShm("cpp", 0)
	if err != nil {
		t.Fatalf("newCovShm: %v", err)
	}
	path := shm.path
	defer func() {
		if err := shm.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected shm file %s to be removed on Close", path)
		}
	}()

	if !strings.HasPrefix(shm.EnvVar(), "CRUCIBLE_COV_SHM=") {
		t.Fatalf("unexpected EnvVar: %q", shm.EnvVar())
	}

	// Simulate a child process opening and mapping the same file.
	childFile, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open child shm: %v", err)
	}
	defer childFile.Close()

	childMap, err := syscall.Mmap(int(childFile.Fd()), 0, covMapSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		t.Fatalf("mmap child shm: %v", err)
	}
	defer func() { _ = syscall.Munmap(childMap) }()

	tracker := newCovTracker()

	// First execution hits 3 edges.
	shm.Reset()
	childMap[1] = 1
	childMap[42] = 1
	childMap[65535] = 1
	if got := tracker.DiffAndRecord(shm); got != 3 {
		t.Fatalf("first diff: got %d, want 3", got)
	}

	// Second execution hits the same 3 edges: 0 new edges.
	shm.Reset()
	childMap[1] = 1
	childMap[42] = 1
	childMap[65535] = 1
	if got := tracker.DiffAndRecord(shm); got != 0 {
		t.Fatalf("repeat diff: got %d, want 0", got)
	}

	// Third execution hits 1 old + 2 new edges.
	shm.Reset()
	childMap[42] = 1
	childMap[100] = 1
	childMap[2048] = 1
	if got := tracker.DiffAndRecord(shm); got != 2 {
		t.Fatalf("third diff: got %d, want 2", got)
	}
}

func TestCovTrackerConcurrent(t *testing.T) {
	tracker := newCovTracker()
	const workers = 4
	shms := make([]*covShm, workers)
	for i := range workers {
		s, err := newCovShm("rs", i)
		if err != nil {
			t.Fatalf("newCovShm(%d): %v", i, err)
		}
		defer s.Close()
		shms[i] = s
	}

	var wg sync.WaitGroup
	totals := make([]int, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			shm := shms[id]
			shm.Reset()
			for j := 1; j <= 100; j++ {
				shm.data[j] = 1
			}
			shm.data[1000+id] = 1
			totals[id] = tracker.DiffAndRecord(shm)
		}(i)
	}
	wg.Wait()

	sum := 0
	for _, n := range totals {
		sum += n
	}
	// 100 shared edges + 4 unique edges = 104 total unique edges across all workers.
	if sum != 104 {
		t.Fatalf("concurrent total new edges: got %d, want 104 (per-worker=%v)", sum, totals)
	}
}
