package bench

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFsyncLatency(t *testing.T) {
	dir := t.TempDir()
	f, err := os.OpenFile(filepath.Join(dir, "a.log"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rec := make([]byte, 128)
	const n = 2000
	for i := range rec {
		rec[i] = 'x'
	}
	// warm
	for i := 0; i < 100; i++ {
		f.Write(rec)
		f.Sync()
	}
	var total int64
	var maxV int64
	for i := 0; i < n; i++ {
		start := nanotime()
		if _, err := f.Write(rec); err != nil {
			t.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		d := nanotime() - start
		total += d
		if d > maxV {
			maxV = d
		}
	}
	t.Logf("write+fsync avg=%dµs max=%dµs n=%d", total/n/1000, maxV/1000, n)
}
