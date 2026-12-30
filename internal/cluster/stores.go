package cluster

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
	"go.etcd.io/bbolt"
)

// raftStores are this proxy's Raft log, stable store and snapshots. valkey is set for
// the valkey store.
type raftStores struct {
	logs   raft.LogStore
	stable raft.StableStore
	snaps  raft.SnapshotStore
	close  func() error
	valkey *valkeyStore
}

// openStores opens the stores cluster.raft.store names. An empty store is memory. The
// Valkey store uses k, and its calls that repeat until Valkey answers stop once stop
// closes.
func openStores(cl config.Cluster, k *Valkey, hlog hclog.Logger, log *slog.Logger, stop <-chan struct{}) (raftStores, error) {
	switch cl.Raft.Store {
	case "", config.RaftStoreMemory:
		m := raft.NewInmemStore()
		return raftStores{logs: m, stable: m, snaps: &memSnapshots{}, close: func() error { return nil }}, nil
	case config.RaftStoreDir:
		return openDirStores(cl.Raft.DataDir, hlog)
	case config.RaftStoreValkey:
		return openValkeyStores(cl.ID, cl.Raft.Valkey, k, log, stop)
	}
	return raftStores{}, fmt.Errorf("cluster.raft.store %q is not memory, dir or valkey", cl.Raft.Store)
}

func openDirStores(dir string, hlog hclog.Logger) (raftStores, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return raftStores{}, fmt.Errorf("cluster.raft.data_dir: %w", err)
	}
	store, err := raftboltdb.New(raftboltdb.Options{Path: filepath.Join(dir, "raft.db"), BoltOptions: &bbolt.Options{Timeout: time.Second}})
	if err != nil {
		return raftStores{}, fmt.Errorf("cluster.raft.data_dir: %s: %w", filepath.Join(dir, "raft.db"), err)
	}
	snaps, err := raft.NewFileSnapshotStoreWithLogger(dir, 2, hlog.Named("snapshot"))
	if err != nil {
		_ = store.Close()
		return raftStores{}, fmt.Errorf("cluster.raft.data_dir: %w", err)
	}
	return raftStores{logs: store, stable: store, snaps: snaps, close: store.Close}, nil
}

// raft's stable-store keys for the current term and the term of the last vote.
var keyCurrentTerm, keyLastVoteTerm = []byte("CurrentTerm"), []byte("LastVoteTerm")

// dropTermWithoutLog sets each of keys to 0 in a store with no log and no snapshot, and
// reports whether it changed one. Without keyCurrentTerm the store counts as empty.
func dropTermWithoutLog(logs raft.LogStore, stable raft.StableStore, snaps raft.SnapshotStore, keys ...[]byte) (bool, error) {
	idx, err := logs.LastIndex()
	if err != nil || idx > 0 {
		return false, err
	}
	list, err := snaps.List()
	if err != nil || len(list) > 0 {
		return false, err
	}
	dropped := false
	for _, k := range keys {
		v, err := stable.GetUint64(k)
		if err != nil && err.Error() != errStableNotFound.Error() {
			return dropped, err
		}
		if v == 0 {
			continue
		}
		if err := stable.SetUint64(k, 0); err != nil {
			return dropped, err
		}
		dropped = true
	}
	return dropped, nil
}

// errLogWrite marks a log write that failed. Raft answers an Apply with it, and the
// entry may be in the store all the same.
var errLogWrite = errors.New("raft log write failed")

type markLogWrites struct{ raft.LogStore }

func (m markLogWrites) StoreLog(l *raft.Log) error { return m.StoreLogs([]*raft.Log{l}) }

func (m markLogWrites) StoreLogs(logs []*raft.Log) error {
	if err := m.LogStore.StoreLogs(logs); err != nil {
		return fmt.Errorf("%w: %w", errLogWrite, err)
	}
	return nil
}

// memSnapshots keeps the latest complete snapshot in memory. A sink stores its snapshot
// on Close, unless a newer one is stored.
type memSnapshots struct {
	mu   sync.Mutex
	meta *raft.SnapshotMeta
	data []byte
}

func (m *memSnapshots) Create(version raft.SnapshotVersion, index, term uint64, configuration raft.Configuration,
	configurationIndex uint64, _ raft.Transport) (raft.SnapshotSink, error) {
	return &memSink{m: m, meta: raft.SnapshotMeta{Version: version, ID: fmt.Sprintf("%d-%d-%d", term, index, time.Now().UnixMilli()),
		Index: index, Term: term, Configuration: configuration, ConfigurationIndex: configurationIndex}}, nil
}

func (m *memSnapshots) List() ([]*raft.SnapshotMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.meta == nil {
		return []*raft.SnapshotMeta{}, nil
	}
	meta := *m.meta
	return []*raft.SnapshotMeta{&meta}, nil
}

func (m *memSnapshots) Open(id string) (*raft.SnapshotMeta, io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.meta == nil || m.meta.ID != id {
		return nil, nil, fmt.Errorf("no snapshot %s", id)
	}
	meta := *m.meta
	return &meta, io.NopCloser(bytes.NewReader(m.data)), nil
}

type memSink struct {
	m    *memSnapshots
	meta raft.SnapshotMeta
	buf  bytes.Buffer
}

func (k *memSink) Write(p []byte) (int, error) {
	n, err := k.buf.Write(p)
	k.meta.Size += int64(n)
	return n, err
}

func (k *memSink) ID() string { return k.meta.ID }

func (k *memSink) Cancel() error {
	k.buf.Reset()
	return nil
}

func (k *memSink) Close() error {
	k.m.mu.Lock()
	defer k.m.mu.Unlock()
	if k.m.meta != nil && k.meta.Index < k.m.meta.Index {
		return fmt.Errorf("snapshot at %d: a newer one at %d is stored", k.meta.Index, k.m.meta.Index)
	}
	meta := k.meta
	k.m.meta, k.m.data = &meta, k.buf.Bytes()
	return nil
}
