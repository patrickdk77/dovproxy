package cluster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fence-backend")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { // #nosec G306 -- the code under test runs this script
		t.Fatal(err)
	}
	return p
}

func TestCommandConfirmer(t *testing.T) {
	out := filepath.Join(t.TempDir(), "args")
	c := &commandConfirmer{path: script(t, `echo "$@" > `+out+`; exit 0`)}
	if dead, err := c.Confirm(t.Context(), "dovecot-0", time.Now(), time.Time{}); !dead || err != nil {
		t.Fatalf("exit 0: %v %v", dead, err)
	}
	if b, _ := os.ReadFile(filepath.Clean(out)); string(b) != "dovecot-0\n" {
		t.Fatalf("the command got %q, want the backend ID", b)
	}
	c = &commandConfirmer{path: script(t, `echo "BMC unreachable"; exit 3`)}
	if dead, err := c.Confirm(t.Context(), "dovecot-0", time.Now(), time.Time{}); dead || err == nil || !strings.Contains(err.Error(), "BMC unreachable") {
		t.Fatalf("exit 3: %v %v", dead, err)
	}
	c = &commandConfirmer{path: script(t, `exec sleep 30`)}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if dead, err := c.Confirm(ctx, "dovecot-0", time.Now(), time.Time{}); dead || err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a hung command: %v %v after %s", dead, err, time.Since(start))
	}
}

func pod(name string, created time.Time, statuses ...corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "mail", CreationTimestamp: metav1.NewTime(created)},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: statuses}}
}

func TestKubernetesConfirmer(t *testing.T) {
	down := time.Now().Add(-time.Minute).Truncate(time.Second)
	renewed := down.Add(-20 * time.Second).Add(300 * time.Millisecond)
	running := corev1.ContainerStatus{Name: "dovecot", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
	terminated := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 137, FinishedAt: metav1.NewTime(down.Add(-time.Second))}}
	restarted := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(down.Add(time.Second))}}
	lost := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 137, Reason: "ContainerStatusUnknown"}}
	pending := func(name string, created time.Time, statuses ...corev1.ContainerStatus) *corev1.Pod {
		p := pod(name, created, statuses...)
		p.Status.Phase = corev1.PodPending
		return p
	}
	waiting := func(reason string) corev1.ContainerState {
		return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}
	}
	client := fake.NewSimpleClientset(
		pod("dovecot-1", down.Add(-time.Hour), running),
		pod("dovecot-2", down.Add(time.Second), running),
		pod("dovecot-3", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: terminated}),
		pod("dovecot-4", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: running.State, LastTerminationState: restarted}),
		pod("dovecot-5", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: running.State,
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(down.Add(-time.Second))}}}),
		pod("dovecot-6", down.Add(-time.Hour), running),
		pod("dovecot-7", down.Add(-time.Hour), corev1.ContainerStatus{Name: "fence", State: terminated}, running),
		pod("dovecot-8", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: terminated},
			corev1.ContainerStatus{Name: "fence", State: running.State, LastTerminationState: restarted}),
		pending("dovecot-9", down.Add(-time.Second)),
		pending("dovecot-10", down.Add(-time.Second), corev1.ContainerStatus{Name: "dovecot", State: waiting("ContainerCreating")}),
		pending("dovecot-11", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: waiting("CrashLoopBackOff"), RestartCount: 3,
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(down.Add(-time.Second))}}}),
		pod("dovecot-12", renewed.Truncate(time.Second), corev1.ContainerStatus{Name: "dovecot"}),
		pod("dovecot-13", down.Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot", State: lost}),
		pod("dovecot-14", down.Add(-time.Hour)),
		pod("dovecot-15", renewed.Truncate(time.Second).Add(time.Second), running),
	)
	c := &kubeConfirmer{ns: "mail", client: client}
	defer c.close()
	for id, want := range map[string]bool{"dovecot-0": false, "dovecot-1": false, "dovecot-2": true, "dovecot-3": true, "dovecot-4": true,
		"dovecot-5": false, "dovecot-6": false, "dovecot-7": false, "dovecot-8": true, "dovecot-9": true, "dovecot-10": true,
		"dovecot-11": false, "dovecot-12": false, "dovecot-13": false, "dovecot-14": false, "dovecot-15": true} {
		dead, err := c.Confirm(t.Context(), id, down, renewed)
		if dead != want || (err == nil) != want {
			t.Errorf("%s: dead %v err %v, want %v", id, dead, err, want)
		}
	}
	for _, id := range []string{"dovecot-9", "dovecot-10", "dovecot-15"} {
		if dead, err := c.Confirm(t.Context(), id, down, time.Time{}); dead || err == nil {
			t.Errorf("%s with no renewal on record: dead %v err %v, want an error", id, dead, err)
		}
	}
	if err := client.CoreV1().Pods("mail").Delete(t.Context(), "dovecot-6", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "dovecot-6 dead once the watch saw its pod deleted", func() bool {
		dead, err := c.Confirm(t.Context(), "dovecot-6", down, renewed)
		return dead && err == nil
	})
	if dead, err := c.Confirm(t.Context(), "dovecot-0", down, renewed); dead || err == nil || !strings.Contains(err.Error(), "never listed") {
		t.Fatalf("a pod the watch never listed: %v %v", dead, err)
	}
	if c.Name() != "kubernetes" {
		t.Fatal(c.Name())
	}
}

// Before it answers dead, the confirmer reads the pod from the API server, and that
// copy alone decides: a read that fails settles nothing, a pod that runs is not dead
// whatever the watch's copy says, and a pod the API server no longer has is dead.
func TestKubernetesConfirmerReadsThePodLive(t *testing.T) {
	down := time.Now().Add(-time.Minute).Truncate(time.Second)
	running := corev1.ContainerStatus{Name: "dovecot", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
	client := fake.NewSimpleClientset(
		pod("dovecot-1", down.Add(time.Second), running),
		pod("dovecot-2", down.Add(time.Second), running),
		pod("dovecot-3", down.Add(time.Second), running),
	)
	client.PrependReactor("get", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		switch a.(k8stesting.GetAction).GetName() {
		case "dovecot-1":
			return true, nil, errors.New("connection refused")
		case "dovecot-2":
			return true, pod("dovecot-2", down.Add(-time.Hour), running), nil
		}
		return false, nil, nil
	})
	c := &kubeConfirmer{ns: "mail", client: client}
	defer c.close()
	if dead, err := c.Confirm(t.Context(), "dovecot-1", down, time.Time{}); dead || err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("a live read that fails: dead %v err %v", dead, err)
	}
	if dead, err := c.Confirm(t.Context(), "dovecot-2", down, time.Time{}); dead || err == nil {
		t.Errorf("a live copy that runs since before the backend went down: dead %v err %v", dead, err)
	}
	if dead, err := c.Confirm(t.Context(), "dovecot-3", down, time.Time{}); !dead || err != nil {
		t.Errorf("a live copy created after the backend went down: dead %v err %v", dead, err)
	}
	c.emu.Lock()
	if c.gone == nil {
		c.gone = map[string]bool{}
	}
	c.gone["dovecot-9"], c.gone["dovecot-7"] = true, true
	c.emu.Unlock()
	if dead, err := c.Confirm(t.Context(), "dovecot-9", down, time.Time{}); !dead || err != nil {
		t.Errorf("a pod the watch saw deleted and the API server does not have: dead %v err %v", dead, err)
	}
	client.PrependReactor("get", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.GetAction).GetName() == "dovecot-7" {
			return true, pod("dovecot-7", down.Add(-time.Hour), running), nil
		}
		return false, nil, nil
	})
	if dead, err := c.Confirm(t.Context(), "dovecot-7", down, time.Time{}); dead || err == nil {
		t.Errorf("a pod the watch saw deleted that the API server shows running since before: dead %v err %v", dead, err)
	}
}

// Confirm gives up when its context ends, and a closed confirmer starts its watch
// again; a namespace set back to empty takes a new confirmer.
func TestKubernetesConfirmerLifecycle(t *testing.T) {
	client := fake.NewSimpleClientset()
	block := make(chan struct{})
	defer close(block)
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		<-block
		return false, nil, nil
	})
	c := &kubeConfirmer{ns: "mail", client: client}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Confirm(ctx, "dovecot-0", time.Now(), time.Time{}); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a watch that never syncs: %v after %s", err, time.Since(start))
	}
	c2 := &kubeConfirmer{ns: "mail", client: fake.NewSimpleClientset(pod("dovecot-1", time.Now(), corev1.ContainerStatus{Name: "dovecot"}))}
	if _, err := c2.Confirm(t.Context(), "dovecot-1", time.Now().Add(-time.Hour), time.Time{}); err != nil {
		t.Fatal(err)
	}
	c2.close()
	if c2.lister != nil {
		t.Fatal("a closed confirmer keeps answering from its stopped watch")
	}
	if dead, err := c2.Confirm(t.Context(), "dovecot-1", time.Now().Add(-time.Hour), time.Time{}); !dead || err != nil {
		t.Fatalf("after a close: %v %v", dead, err)
	}
	c2.close()
	n := &Node{}
	a := n.kubeConfirmer("mail")
	if b := n.kubeConfirmer("mail"); b != a {
		t.Fatal("the same namespace made a new confirmer")
	}
	if b := n.kubeConfirmer(""); b == a || b.(*kubeConfirmer).ns != "" {
		t.Fatal("a namespace set back to empty kept the old one")
	}
}

func TestCommandOutputIsBounded(t *testing.T) {
	w := &headWriter{max: 500}
	for range 10 {
		if n, err := w.Write([]byte(strings.Repeat("x", 300))); n != 300 || err != nil {
			t.Fatalf("write %d %v", n, err)
		}
	}
	if len(w.buf) != 500 {
		t.Fatalf("kept %d bytes, want the first 500", len(w.buf))
	}
	c := &commandConfirmer{path: script(t, `yes x | head -c 100000; exit 1`)}
	if _, err := c.Confirm(t.Context(), "dovecot-0", time.Now(), time.Time{}); err == nil || len(err.Error()) > 700 {
		t.Fatalf("the error carries %d bytes of output", len(err.Error()))
	}
}

// A leader with failover.confirm kubernetes starts the pod watch when it takes over,
// so a backend's pod deleted before the first question still counts as dead.
func TestKubernetesWatchStartsWithTheLeader(t *testing.T) {
	client := fake.NewSimpleClientset(pod("b1", time.Now().Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}))
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Failover = config.Failover{Confirm: config.ConfirmKubernetes, Kubernetes: config.FailoverKubernetes{Namespace: "mail"}}
		o.kubeClient = client
	})
	var kc *kubeConfirmer
	waitUntil(t, 10*time.Second, "the pod watch", func() bool {
		n.kmu.Lock()
		kc = n.kube
		n.kmu.Unlock()
		if kc == nil {
			return false
		}
		kc.mu.Lock()
		defer kc.mu.Unlock()
		return kc.lister != nil
	})
	c := n.confirmer(n.settings())
	if dead, err := c.Confirm(t.Context(), "b1", time.Now().Add(-time.Minute), time.Time{}); dead || err == nil {
		t.Fatalf("b1 before its pod is deleted: dead %v err %v", dead, err)
	}
	if err := client.CoreV1().Pods("mail").Delete(t.Context(), "b1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "b1 dead once its pod is deleted", func() bool {
		dead, err := c.Confirm(t.Context(), "b1", time.Now().Add(-time.Minute), time.Time{})
		return dead && err == nil
	})
}

// podWatch reports whether n's pod watch runs.
func podWatch(n *Node) bool {
	n.kmu.Lock()
	kc := n.kube
	n.kmu.Unlock()
	if kc == nil {
		return false
	}
	kc.mu.Lock()
	defer kc.mu.Unlock()
	return kc.lister != nil
}

// A proxy that stops leading stops its pod watch, and the new leader starts its own.
func TestKubernetesWatchStopsWithLeadership(t *testing.T) {
	client := fake.NewSimpleClientset(pod("b1", time.Now().Add(-time.Hour), corev1.ContainerStatus{Name: "dovecot"}))
	c, l, _ := threeManual(t, func(o *Options) {
		o.Failover = config.Failover{Confirm: config.ConfirmKubernetes, Kubernetes: config.FailoverKubernetes{Namespace: "mail"}}
		o.kubeClient = client
	})
	waitUntil(t, 10*time.Second, "the leader's pod watch", func() bool { return podWatch(l) })
	var to *Node
	for _, n := range c.nodes {
		if n != l {
			to = n
			break
		}
	}
	if err := waitFuture(t.Context(), l.raft().LeadershipTransferToServer(raft.ServerID(to.self()), raft.ServerAddress(to.cfg.Load().Raft.Listen))); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the new leader's pod watch", func() bool { return c.leader() == to && podWatch(to) })
	waitUntil(t, 5*time.Second, "the old leader's pod watch to stop", func() bool { return !podWatch(l) })
}
