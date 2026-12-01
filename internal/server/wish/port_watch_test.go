package wish

import (
	"context"
	"testing"
	"time"

	"warden/internal/wishwire"
)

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
	watch.replaceGrants(map[int]string{3000: ""})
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
	watch.replaceGrants(nil)
	if grant.Err() == nil {
		t.Fatal("disappearing port did not cancel its old grant")
	}
	watch.replaceGrants(map[int]string{3000: ""})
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
