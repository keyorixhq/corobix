package jobs

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateRange(t *testing.T) {
	for n, bad := range map[int]bool{-1: true, 0: true, 1: false, 16: false, 17: true} {
		if err := Validate(n); (err != nil) != bad {
			t.Errorf("Validate(%d) = %v", n, err)
		}
	}
}

func TestParallelRule(t *testing.T) {
	for _, c := range []struct {
		jobs, cpus, explicit, want int
		warn                       bool
	}{
		{1, 8, 0, 2, false}, // unchanged default
		{1, 1, 0, 2, false}, // unchanged default, whatever the CPUs
		{2, 8, 0, 4, false}, // derived: 2 x 4 = 8
		{4, 8, 0, 2, false}, //
		{3, 8, 0, 2, false}, // rounds down: 6 <= 8
		{8, 4, 0, 1, false}, // never below 1
		{2, 8, 4, 4, false}, // explicit, fits
		{4, 8, 4, 4, true},  // explicit wins, product 16 > 8: warning
		{1, 2, 3, 3, true},  // explicit, 3 > 2
	} {
		got, warn := Parallel(c.jobs, c.cpus, c.explicit)
		if got != c.want || (warn != "") != c.warn {
			t.Errorf("Parallel(%d,%d,%d) = %d,%q want %d warn=%v", c.jobs, c.cpus, c.explicit, got, warn, c.want, c.warn)
		}
		if c.explicit == 0 && c.jobs > 1 && got*c.jobs > c.cpus && c.cpus >= c.jobs {
			t.Errorf("derived product %d x %d exceeds %d CPUs", c.jobs, got, c.cpus)
		}
	}
}

func TestPoolStartsInOrderAndNeverExceedsN(t *testing.T) {
	var active, peak int32
	var mu sync.Mutex
	var order []int
	slotBusy := make([]int32, 3)
	n := Pool(context.Background(), 3, 12, func(i, slot int) {
		mu.Lock()
		order = append(order, i)
		mu.Unlock()
		if atomic.AddInt32(&slotBusy[slot], 1) != 1 {
			t.Errorf("slot %d used twice at once", slot)
		}
		a := atomic.AddInt32(&active, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if a <= p || atomic.CompareAndSwapInt32(&peak, p, a) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&active, -1)
		atomic.AddInt32(&slotBusy[slot], -1)
	})
	if n != 12 || len(order) != 12 {
		t.Fatalf("started %d, ran %d", n, len(order))
	}
	if peak > 3 {
		t.Errorf("peak concurrency %d > 3", peak)
	}
	if peak < 2 {
		t.Errorf("peak concurrency %d: nothing ran in parallel", peak)
	}
	seen := map[int]bool{}
	for _, i := range order {
		seen[i] = true
	}
	if len(seen) != 12 {
		t.Errorf("indexes run: %v", order)
	}
	// With one slot the start order is observable: it is the index order.
	var one []int
	Pool(context.Background(), 1, 6, func(i, _ int) { one = append(one, i) })
	for k, i := range one {
		if i != k {
			t.Errorf("single-slot order %v", one)
			break
		}
	}
}

// A cancellation stops new starts and waits for the running ones.
func TestPoolDrainsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var finished int32
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	done := make(chan int)
	go func() {
		done <- Pool(ctx, 2, 10, func(i, slot int) {
			started <- struct{}{}
			<-release
			atomic.AddInt32(&finished, 1)
		})
	}()
	<-started
	<-started // both slots busy
	cancel()
	select {
	case <-done:
		t.Fatal("Pool returned while copies were still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	n := <-done
	if n != 2 || atomic.LoadInt32(&finished) != 2 {
		t.Errorf("started %d, finished %d; want 2 and 2", n, finished)
	}
}

func TestPoolCountZeroAndCancelledBeforeStart(t *testing.T) {
	if n := Pool(context.Background(), 4, 0, func(int, int) { t.Error("ran") }); n != 0 {
		t.Errorf("started %d", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n := Pool(ctx, 4, 5, func(int, int) { t.Error("ran") }); n != 0 {
		t.Errorf("started %d after cancel", n)
	}
}

// A panic in a call comes out of Pool on the caller's goroutine, after the others finished,
// and no further index is started.
func TestPoolRepanicsInCaller(t *testing.T) {
	var ran int32
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("recovered %v", r)
		}
		if n := atomic.LoadInt32(&ran); n > 4 {
			t.Errorf("%d started after a panic", n)
		}
	}()
	Pool(context.Background(), 2, 50, func(i, _ int) {
		atomic.AddInt32(&ran, 1)
		time.Sleep(5 * time.Millisecond)
		if i == 0 {
			panic("boom")
		}
	})
	t.Error("no panic")
}
