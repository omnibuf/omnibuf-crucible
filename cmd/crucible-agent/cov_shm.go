package main

import (
	"fmt"
	"os"
	"sync"
	"syscall"
)

const covMapSize = 65536

// covTracker maintains the per-runtime cumulative bitmap of observed LLVM
// trace-pc-guard branch indices across all workers in an adapterPool.
type covTracker struct {
	mu   sync.Mutex
	seen [covMapSize]byte
}

func newCovTracker() *covTracker {
	return &covTracker{}
}

// DiffAndRecord compares shm's bitmap against the cumulative seen bitmap,
// marks newly hit edges as seen, and returns the count of newly discovered edges.
func (t *covTracker) DiffAndRecord(shm *covShm) int {
	if t == nil || shm == nil || len(shm.data) < covMapSize {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	newEdges := 0
	data := shm.data[:covMapSize]
	for i := 0; i < covMapSize; i++ {
		if data[i] != 0 && t.seen[i] == 0 {
			t.seen[i] = 1
			newEdges++
		}
	}
	return newEdges
}

// covShm owns a 65536-byte shared-memory bitmap file mapped into the agent
// process and passed to a single adapter worker via CRUCIBLE_COV_SHM.
type covShm struct {
	path string
	file *os.File
	data []byte
}

func newCovShm(runtimeName string, workerIdx int) (*covShm, error) {
	dir := os.TempDir()
	if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
		if f, err := os.CreateTemp("/dev/shm", fmt.Sprintf("crucible-cov-%s-%d-*", runtimeName, workerIdx)); err == nil {
			return initCovShmFile(f)
		}
	}
	f, err := os.CreateTemp(dir, fmt.Sprintf("crucible-cov-%s-%d-*", runtimeName, workerIdx))
	if err != nil {
		return nil, err
	}
	return initCovShmFile(f)
}

func initCovShmFile(f *os.File) (*covShm, error) {
	path := f.Name()
	if err := f.Truncate(covMapSize); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, covMapSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return &covShm{
		path: path,
		file: f,
		data: data,
	}, nil
}

// Reset zeroes the shared-memory bitmap before executing a request.
func (c *covShm) Reset() {
	if c == nil || len(c.data) == 0 {
		return
	}
	clear(c.data)
}

// EnvVar returns the CRUCIBLE_COV_SHM=<path> environment entry for the worker.
func (c *covShm) EnvVar() string {
	if c == nil || c.path == "" {
		return ""
	}
	return "CRUCIBLE_COV_SHM=" + c.path
}

// Close unmaps and removes the backing shared-memory file.
func (c *covShm) Close() error {
	if c == nil {
		return nil
	}
	var firstErr error
	if c.data != nil {
		if err := syscall.Munmap(c.data); err != nil && firstErr == nil {
			firstErr = err
		}
		c.data = nil
	}
	if c.file != nil {
		if err := c.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		c.file = nil
	}
	if c.path != "" {
		if err := os.Remove(c.path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
		c.path = ""
	}
	return firstErr
}
