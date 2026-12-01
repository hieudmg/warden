package wish

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"warden/internal/client/portwatch"
	"warden/internal/wishwire"
)

func TestWishPortWatchDoesNotPublishDelayedScan(t *testing.T) {
	t.Run("single grant", func(t *testing.T) { testWishPortWatchDelayedScan(t, 1) })
	t.Run("over port cap", func(t *testing.T) { testWishPortWatchDelayedScan(t, wishwire.MaxPortWatchPorts+1) })
}

func testWishPortWatchDelayedScan(t *testing.T, stalePorts int) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		owner := &listener{keys: map[string]bool{"caller": true}, conns: make(map[*callerConn]struct{})}
		control := &callerConn{owner: owner, ctx: ctx, fingerprint: "caller"}
		relay := &callerConn{owner: owner, ctx: ctx, fingerprint: "caller"}
		owner.conns[control], owner.conns[relay] = struct{}{}, struct{}{}
		w := &wishPortWatch{control: control, ctx: ctx, grants: make(map[int]portWatchGrant)}
		id := wishwire.PortWatchID{1}
		if !w.register(id) {
			t.Fatal("could not register watch")
		}
		ranges, err := portwatch.ParsePortRanges("3000-3300")
		if err != nil {
			t.Fatal(err)
		}
		read, write := io.Pipe()
		defer read.Close()
		scans := 0
		go func() {
			defer write.Close()
			w.poll(ranges, write, io.Discard, nil, nil, func() (map[int]string, error) {
				scans++
				if scans == 1 {
					// A complete but stale result arrives well before the
					// SSH I/O timeout. Advance a fake clock, not wall time.
					time.Sleep(wishPortWatchLease + time.Second)
					ports := make(map[int]string, stalePorts)
					for i := range stalePorts {
						ports[3000+i] = ""
					}
					return ports, nil
				}
				// This scan fits its lease, but should not be given a
				// fresh six seconds just because it completed now.
				time.Sleep(wishPortWatchLease - time.Second)
				return map[int]string{3001: ""}, nil
			})
		}()
		ports, err := wishwire.ReadPortWatchSnapshot(read)
		if err != nil {
			t.Fatalf("expected a fresh snapshot after delayed scan: %v", err)
		}
		if _, ok := ports[3001]; !ok || len(ports) != 1 {
			t.Errorf("published delayed scan instead of fresh result: %v", ports)
		}
		if offered, _ := owner.acquirePortWatchRelay(relay, id, 3000); offered != nil {
			offered.releaseStream()
			t.Error("delayed scan authorized a new relay")
		}
		if granted, _ := owner.acquirePortWatchRelay(relay, id, 3001); granted != w {
			t.Error("fresh result did not authorize a relay")
		} else {
			granted.releaseStream()
		}
		time.Sleep(time.Second)
		if granted, _ := owner.acquirePortWatchRelay(relay, id, 3001); granted != nil {
			granted.releaseStream()
			t.Error("relay admission outlived the successful scan's start-based lease")
		}
	})
}

func TestWishPortWatchAdmissionExpiresAndJoinsBeforeReuse(t *testing.T) {
	owner := &listener{keys: map[string]bool{"test": true}, conns: make(map[*callerConn]struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &callerConn{owner: owner, ctx: ctx, fingerprint: "test"}
	relay := &callerConn{owner: owner, ctx: ctx, fingerprint: "test"}
	owner.conns[control], owner.conns[relay] = struct{}{}, struct{}{}
	watch := &wishPortWatch{control: control, ctx: ctx, grants: make(map[int]portWatchGrant)}
	id := wishwire.PortWatchID{1}
	if !watch.register(id) {
		t.Fatal("could not register watch")
	}
	watch.replaceGrants(map[int]string{3000: ""}, time.Now())
	var grant context.Context
	for range wishwire.MaxPortWatchStreams {
		w, ctx := owner.acquirePortWatchRelay(relay, id, 3000)
		if w != watch || ctx.Err() != nil {
			t.Fatal("relay refused before limit")
		}
		grant = ctx
	}
	if w, _ := owner.acquirePortWatchRelay(relay, id, 3000); w != nil {
		t.Fatal("relay exceeded admission limit")
	}
	watch.replaceGrants(nil, time.Now())
	if grant.Err() == nil {
		t.Fatal("disappearing port did not cancel its old grant")
	}
	watch.replaceGrants(map[int]string{3000: ""}, time.Now())
	if w, _ := owner.acquirePortWatchRelay(relay, id, 3000); w != nil {
		t.Fatal("canceled streams still cleaning up did not count against limit")
	}
	for range wishwire.MaxPortWatchStreams {
		watch.releaseStream()
	}
	if w, ctx := owner.acquirePortWatchRelay(relay, id, 3000); w != watch || ctx.Err() != nil {
		t.Fatal("reappearing port did not receive a new grant")
	}
	watch.releaseStream()

	owner.mu.Lock()
	watch.observed = time.Now().Add(-wishPortWatchLease - time.Second)
	owner.mu.Unlock()
	if w, _ := owner.acquirePortWatchRelay(relay, id, 3000); w != nil {
		t.Fatal("stale observation authorized relay")
	}
	watch.unregister(id)
	watch.workers.Wait()
}
