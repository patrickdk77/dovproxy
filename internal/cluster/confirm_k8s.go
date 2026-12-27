package cluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/config"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

const serviceAccountNamespace = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// kubeConfirmer reads the backends' pods, named by backend ID, from a watch on the
// pods of one namespace. A backend is dead when the watch saw its pod and then saw it
// deleted, when the pod under its name was created after the backend went down or
// after its fence agent's last renewal, or when every one of its containers
// terminated after the backend went down, at a time the kubelet wrote. The kubelet
// reports a termination, so a hung node, whose kubelet reports nothing, never
// confirms, and a pod the watch never listed settles nothing. Before it answers dead
// it reads the pod from the API server once, and that copy alone decides, so a stale
// watch never settles a death.
type kubeConfirmer struct {
	// want is failover.kubernetes.namespace; ns is the namespace in use, the service
	// account's when want is empty.
	want   string
	ns     string
	client kubernetes.Interface

	mu     sync.Mutex
	stop   chan struct{}
	lister func(name string) (*corev1.Pod, bool, error)

	emu    sync.Mutex
	gone   map[string]bool
	warned string
}

func (c *kubeConfirmer) Name() string         { return "kubernetes" }
func (c *kubeConfirmer) Retry() time.Duration { return time.Second }

func (n *Node) kubeConfirmer(ns string) Confirmer {
	n.kmu.Lock()
	defer n.kmu.Unlock()
	if n.kube == nil || n.kube.want != ns {
		if n.kube != nil {
			n.kube.close()
		}
		n.kube = &kubeConfirmer{want: ns, ns: ns, client: n.o.kubeClient}
	}
	return n.kube
}

// watchPods starts the pod watch in the background when failover.confirm is
// kubernetes, so the watch has seen a backend's pod before it is deleted. It does
// nothing while a start is in flight or once the watch runs.
func (n *Node) watchPods(ctx context.Context, wg *sync.WaitGroup) {
	st := n.settings()
	if n.conf != nil || st.Failover.Confirm != config.ConfirmKubernetes {
		return
	}
	c, ok := n.kubeConfirmer(st.Failover.Kubernetes.Namespace).(*kubeConfirmer)
	if !ok || !c.mu.TryLock() {
		return
	}
	running := c.lister != nil
	c.mu.Unlock()
	if running {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := c.start(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		c.emu.Lock()
		same := c.warned == err.Error()
		c.warned = err.Error()
		c.emu.Unlock()
		if !same {
			n.log.Warn("could not start the kubernetes pod watch; the leader tries again", "err", err)
		}
	}()
}

// stopPodWatch stops the pod watch when this proxy stops leading.
func (n *Node) stopPodWatch() {
	n.kmu.Lock()
	defer n.kmu.Unlock()
	if n.kube != nil {
		n.kube.close()
	}
}

// seen notes the watch's last word on a pod: there, or deleted.
func (c *kubeConfirmer) seen(obj any, deleted bool) {
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	p, ok := obj.(*corev1.Pod)
	if !ok {
		return
	}
	c.emu.Lock()
	if c.gone == nil {
		c.gone = map[string]bool{}
	}
	c.gone[p.Name] = deleted
	c.emu.Unlock()
}

// start opens the watch on first use, and again after a failed start or a close. It
// waits up to 30 s, or until ctx ends, for the watch to list the pods.
func (c *kubeConfirmer) start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lister != nil {
		return nil
	}
	if c.client == nil {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return fmt.Errorf("kubernetes API: %w", err)
		}
		if c.client, err = kubernetes.NewForConfig(cfg); err != nil {
			return fmt.Errorf("kubernetes API: %w", err)
		}
	}
	if c.ns == "" {
		b, err := os.ReadFile(serviceAccountNamespace)
		if err != nil {
			return fmt.Errorf("failover.kubernetes.namespace is not set and the service account's namespace is unreadable: %w", err)
		}
		c.ns = strings.TrimSpace(string(b))
	}
	f := informers.NewSharedInformerFactoryWithOptions(c.client, 0, informers.WithNamespace(c.ns))
	inf := f.Core().V1().Pods()
	informer := inf.Informer()
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { c.seen(obj, false) },
		UpdateFunc: func(_, obj any) { c.seen(obj, false) },
		DeleteFunc: func(obj any) { c.seen(obj, true) },
	}); err != nil {
		return fmt.Errorf("kubernetes API: %w", err)
	}
	stop := make(chan struct{})
	f.Start(stop)
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !cache.WaitForCacheSync(wctx.Done(), informer.HasSynced) {
		close(stop)
		if ctx.Err() != nil {
			return fmt.Errorf("kubernetes API: %w", ctx.Err())
		}
		return errors.New("kubernetes API: the pod watch did not sync within 30s")
	}
	c.stop = stop
	lister := inf.Lister().Pods(c.ns)
	c.lister = func(name string) (*corev1.Pod, bool, error) {
		p, err := lister.Get(name)
		if apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		return p, true, nil
	}
	return nil
}

func (c *kubeConfirmer) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	c.lister = nil
	c.emu.Lock()
	c.gone = nil
	c.emu.Unlock()
}

func (c *kubeConfirmer) Confirm(ctx context.Context, id string, downSince, renewed time.Time) (bool, error) {
	if err := c.start(ctx); err != nil {
		return false, err
	}
	c.mu.Lock()
	lister, client := c.lister, c.client
	c.mu.Unlock()
	if lister == nil {
		return false, errors.New("kubernetes API: the pod watch was closed")
	}
	p, ok, err := lister(id)
	if err != nil {
		return false, err
	}
	if !ok {
		c.emu.Lock()
		deleted, known := c.gone[id]
		c.emu.Unlock()
		if !known || !deleted {
			return false, fmt.Errorf("the pod watch never listed pod %s/%s; check failover.kubernetes.namespace and that the backend ID is the pod name", c.ns, id)
		}
	} else if !podDead(p, downSince, renewed) {
		return false, c.alive(p)
	}
	p, err = client.CoreV1().Pods(c.ns).Get(ctx, id, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("kubernetes API: reading pod %s/%s: %w", c.ns, id, err)
	}
	if !podDead(p, downSince, renewed) {
		return false, c.alive(p)
	}
	return true, nil
}

func (c *kubeConfirmer) alive(p *corev1.Pod) error {
	return fmt.Errorf("pod %s/%s is %s and not every one of its containers terminated after the backend went down", c.ns, p.Name, p.Status.Phase)
}

// podDead reports whether pod p shows the backend dead: p was created after the
// backend went down, or in a later whole second than the fence agent's last renewal,
// so the agent that renewed ran in an earlier pod of that name, or every container of
// p terminated. A zero renewed settles nothing.
func podDead(p *corev1.Pod, downSince, renewed time.Time) bool {
	created := p.CreationTimestamp.Time
	if created.After(downSince) || !renewed.IsZero() && created.Truncate(time.Second).After(renewed.Truncate(time.Second)) {
		return true
	}
	return allEnded(p.Status.ContainerStatuses, downSince)
}

// allEnded reports whether every container is terminated at a time the kubelet wrote,
// or terminated after since and restarted.
func allEnded(statuses []corev1.ContainerStatus, since time.Time) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, s := range statuses {
		if t := s.State.Terminated; t != nil && !t.FinishedAt.IsZero() {
			continue
		}
		if t := s.LastTerminationState.Terminated; t != nil && t.FinishedAt.After(since) {
			continue
		}
		return false
	}
	return true
}
