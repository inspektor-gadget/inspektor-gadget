// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package containercollection

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/nri/pkg/api"
	nrilog "github.com/containerd/nri/pkg/log"
	"github.com/containerd/nri/pkg/stub"
	securejoin "github.com/cyphar/filepath-securejoin"
	log "github.com/sirupsen/logrus"

	containerutils "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/cri"
	ociannotations "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/oci-annotations"
	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
	containerutilsTypes "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

const (
	// DefaultNRISocketPath is the runtime socket path inside the gadget container.
	DefaultNRISocketPath  = "/run/nri/nri.sock"
	nriReconnectDelay     = time.Second
	nriMaxReconnectDelay  = time.Minute
	nriOwnerLookupTimeout = 30 * time.Second
	// nriDefaultStartWait is used if the runtime did not send its request
	// timeout. NRI's default request timeout is 2s.
	nriDefaultStartWait = time.Second

	crioContainerNameAnnotation = "io.kubernetes.cri-o.Name"
)

// nriPlugin is an NRI plugin that only observes containers. See
// https://github.com/containerd/nri#plugin-registration and
// https://github.com/containerd/nri/blob/main/docs/nri-container-lifecycle.svg
// for the NRI side.
//
//  1. WithNRIConfig starts the stub, which connects to the runtime's NRI
//     socket and registers the plugin.
//  2. The runtime calls Configure, where the plugin checks the runtime and
//     creates a CRI client for enrichment.
//  3. The runtime calls Synchronize with the existing pods and containers:
//     the running ones are added, and the previously known ones that are
//     gone are removed.
//  4. The runtime then calls StartContainer, StopContainer and
//     RemoveContainer as containers come and go.
//
// StartContainer blocks the runtime on purpose: the container's process
// exists but its entrypoint has not run yet, so waiting until the container
// is added lets gadgets enrich and filter its first events. The wait is
// bounded below the NRI request timeout; after that, the container is added
// asynchronously.
//
// All callbacks push their events to a queue processed in order by run(), so
// that a container start is never handled before a pending Synchronize.
// Adding a container can need calls to the runtime over CRI (PID with CRI-O <
// 1.36, image details if NRI lacks them) and to the Kubernetes API (if the
// pod has no labels). They run on this queue, so that the container is fully
// enriched before its entrypoint runs, but they can delay the next events.
// Only the owner reference lookup, which can take up to
// nriOwnerLookupTimeout, goes to a second queue processed by runDeferred().
//
// If the connection to the runtime is lost, e.g. when containerd or CRI-O
// restarts, reconnect() registers the plugin again, and the runtime sends a
// new Synchronize (steps 1-3).
type nriPlugin struct {
	cc             *ContainerCollection
	runtimeName    types.RuntimeName
	runtime        runtimeclient.ContainerRuntimeClient
	stub           stub.Stub
	closed         chan struct{}
	wakeup         chan struct{}
	deferredWakeup chan struct{}

	// expectedRuntime, if set, is the runtime NRI must be served by.
	expectedRuntime types.RuntimeName

	mu sync.Mutex

	eventsMu sync.Mutex
	// Lifecycle events and slow enrichment work are queued independently, so
	// slow enrichment does not delay lifecycle events. See nriPlugin.
	events         []func()
	deferredEvents []func(context.Context)
	wg             sync.WaitGroup

	containers map[string]struct{}
}

// WithNRI uses the Node Resource Interface to get initial containers and
// container start/remove notifications from the runtime.
//
// If socketPath does not exist and HOST_ROOT is set (e.g. /host with "kubectl
// debug node"), socketPath is looked up under HOST_ROOT.
func WithNRI(socketPath string) ContainerCollectionOption {
	return WithNRIConfig(NRIConfig{SocketPath: socketPath})
}

// NRIConfig configures WithNRIConfig.
type NRIConfig struct {
	// SocketPath is the NRI socket, see WithNRI.
	SocketPath string
	// ExpectedRuntime, if set, makes the plugin fail to start if the runtime
	// serving NRI is not this one, e.g. the kubelet's container runtime.
	ExpectedRuntime types.RuntimeName
	// HasFallback means that the caller uses another container hook if NRI
	// fails to start. The errors logged by the NRI stub while starting are
	// then expected and logged at debug level. The error is still returned.
	HasFallback bool
}

// WithNRIConfig is like WithNRI, with more options.
func WithNRIConfig(config NRIConfig) ContainerCollectionOption {
	return func(cc *ContainerCollection) error {
		socketPath := resolveNRISocketPath(config.SocketPath)
		plugin := &nriPlugin{
			cc:              cc,
			expectedRuntime: config.ExpectedRuntime,
			closed:          make(chan struct{}, 1),
			wakeup:          make(chan struct{}, 1),
			deferredWakeup:  make(chan struct{}, 1),
			containers:      make(map[string]struct{}),
		}

		logger := &nriLogger{}
		logger.errorsAsDebug.Store(config.HasFallback)
		nriStub, err := stub.New(
			plugin,
			stub.WithPluginName("inspektor-gadget"),
			// Only observe containers, after other plugins adjusted them.
			stub.WithPluginIdx("90"),
			stub.WithSocketPath(socketPath),
			stub.WithLogger(logger),
			// IG only observes containers: if it is slow, e.g. when
			// StartContainer waits for the container to be added, the
			// runtime should neither fail the request nor disconnect IG.
			stub.WithFailurePolicy(&api.FailurePolicy{KeepConnected: true}),
			stub.WithOnClose(func() {
				select {
				case plugin.closed <- struct{}{}:
				default:
				}
			}),
		)
		if err != nil {
			return fmt.Errorf("creating NRI plugin: %w", err)
		}
		plugin.stub = nriStub

		ctx, cancel := context.WithCancel(context.Background())
		plugin.wg.Add(2)
		go plugin.run(ctx)
		go plugin.runDeferred(ctx)
		if err := nriStub.Start(ctx); err != nil {
			cancel()
			plugin.wg.Wait()
			plugin.removeAllContainers()
			plugin.closeRuntime()
			return fmt.Errorf("starting NRI plugin: %w", err)
		}
		// Errors after a successful start, e.g. when reconnecting, are
		// not expected any more.
		logger.errorsAsDebug.Store(false)

		plugin.wg.Add(1)
		go plugin.reconnect(ctx)
		cc.cleanUpFuncs = append(cc.cleanUpFuncs, func() {
			cancel()
			nriStub.Stop()
			plugin.wg.Wait()
			plugin.closeRuntime()
		})

		return nil
	}
}

// nriLogger logs the NRI stub's messages. The stub logs each registration
// step at info level, which is only useful when debugging.
type nriLogger struct {
	errorsAsDebug atomic.Bool
}

var _ nrilog.Logger = &nriLogger{}

func (*nriLogger) Debugf(_ context.Context, format string, args ...any) {
	log.Debugf("NRI: "+format, args...)
}

func (*nriLogger) Infof(_ context.Context, format string, args ...any) {
	log.Debugf("NRI: "+format, args...)
}

func (*nriLogger) Warnf(_ context.Context, format string, args ...any) {
	log.Warnf("NRI: "+format, args...)
}

func (l *nriLogger) Errorf(_ context.Context, format string, args ...any) {
	if l.errorsAsDebug.Load() {
		log.Debugf("NRI: "+format, args...)
		return
	}
	log.Errorf("NRI: "+format, args...)
}

// Container hooks to detect new containers, see WithContainerHook.
const (
	ContainerHookAuto     = "auto"
	ContainerHookFanotify = "fanotify"
	ContainerHookNRI      = "nri"
)

// ContainerHooks lists the values accepted by WithContainerHook.
var ContainerHooks = []string{ContainerHookAuto, ContainerHookFanotify, ContainerHookNRI}

// WithContainerHook detects new containers with fanotify, with NRI, or with
// NRI if its socket is reachable and fanotify otherwise (auto). NRI only
// reports containers managed via CRI, e.g. Kubernetes pods.
func WithContainerHook(hook, nriSocketPath string, fanotify ContainerCollectionOption) ContainerCollectionOption {
	return func(cc *ContainerCollection) error {
		switch hook {
		case ContainerHookFanotify:
			return fanotify(cc)
		case ContainerHookNRI:
			return WithNRI(nriSocketPath)(cc)
		case ContainerHookAuto:
			if err := WithNRIConfig(NRIConfig{SocketPath: nriSocketPath, HasFallback: true})(cc); err != nil {
				log.Debugf("NRI unavailable, using fanotify: %s", err)
				return fanotify(cc)
			}
			log.Debugf("Using NRI to detect new containers")
			return nil
		default:
			return fmt.Errorf("invalid container hook %q, supported values: %v", hook, ContainerHooks)
		}
	}
}

func resolveNRISocketPath(socketPath string) string {
	if _, err := os.Stat(socketPath); err == nil || host.HostRoot == "/" {
		return socketPath
	}
	hostSocketPath, err := securejoin.SecureJoin(host.HostRoot, socketPath)
	if err != nil {
		return socketPath
	}
	if _, err := os.Stat(hostSocketPath); err != nil {
		return socketPath
	}
	return hostSocketPath
}

// Configure is called by the runtime when the plugin registers. Returning an
// error makes the registration, and so stub.Start, fail. Returning a mask of
// 0 subscribes to the events of the handlers nriPlugin implements.
func (p *nriPlugin) Configure(_ context.Context, _ string, runtime, _ string) (stub.EventMask, error) {
	runtimeName := types.String2RuntimeName(runtime)

	// The NRI socket can be served by a runtime that is not the one creating
	// the pods. For example, with cri-dockerd (e.g. minikube's docker
	// driver), the kubelet uses dockerd, which runs on top of containerd.
	// containerd serves NRI, but dockerd creates the containers through
	// containerd's native API, and only containerd's CRI plugin calls NRI.
	// NRI would then never report the pods. Failing here makes the stub fail
	// to start, so the caller can use another hook.
	if p.expectedRuntime != "" && runtimeName != p.expectedRuntime {
		return 0, fmt.Errorf("NRI is served by %q but containers are created by %q", runtime, p.expectedRuntime)
	}

	p.mu.Lock()
	if p.runtime != nil {
		p.mu.Unlock()
		return 0, nil
	}
	p.runtimeName = runtimeName
	p.mu.Unlock()

	if p.cc.runtimeEnrichment {
		// The container collection already has enrichers using runtime
		// clients configured by the caller, e.g. ig's localmanager.
		return 0, nil
	}

	socketPath, err := getSocketPathFromConfig(runtimeName)
	if err != nil {
		log.Warnf("NRI: runtime enrichment unavailable: getting %s socket path: %s", runtimeName, err)
		return 0, nil
	}
	runtimeClient, err := containerutils.NewContainerRuntimeClient(&containerutilsTypes.RuntimeConfig{
		Name:            runtimeName,
		SocketPath:      socketPath,
		RuntimeProtocol: containerutilsTypes.RuntimeProtocolCRI,
	})
	if err != nil {
		log.Warnf("NRI: runtime enrichment unavailable: creating %s runtime client: %s", runtimeName, err)
		return 0, nil
	}

	p.mu.Lock()
	p.runtime = runtimeClient
	p.mu.Unlock()
	return 0, nil
}

func (p *nriPlugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	p.enqueue(func() {
		p.synchronize(pods, containers)
	})
	return nil, nil
}

func (p *nriPlugin) synchronize(pods []*api.PodSandbox, containers []*api.Container) {
	podsByID := make(map[string]*api.PodSandbox, len(pods))
	for _, pod := range pods {
		podsByID[pod.GetId()] = pod
	}

	running := make(map[string]struct{}, len(containers))
	for _, container := range containers {
		if container.GetState() != api.ContainerState_CONTAINER_RUNNING {
			continue
		}
		if p.addContainer(podsByID[container.GetPodSandboxId()], container) {
			running[container.GetId()] = struct{}{}
		}
	}

	p.mu.Lock()
	var stale []string
	for id := range p.containers {
		if _, ok := running[id]; !ok {
			stale = append(stale, id)
		}
	}
	p.containers = running
	p.mu.Unlock()

	for _, id := range stale {
		p.cc.RemoveContainer(id)
	}
}

// StartContainer is called after the container's process is created, but
// before it is resumed. Wait until the container is added so that gadgets see
// it before its entrypoint runs. The add goes through the event queue so it
// stays ordered after a pending Synchronize. Waiting is bounded below the NRI
// request timeout, because a timeout makes the runtime drop the plugin unless
// it supports KeepConnected. If the wait times out, the container is still
// added, but its entrypoint can run first, and gadgets can miss its first
// events.
func (p *nriPlugin) StartContainer(ctx context.Context, pod *api.PodSandbox, container *api.Container) error {
	done := make(chan struct{})
	p.enqueue(func() {
		defer close(done)
		p.addContainer(pod, container)
	})

	wait := nriDefaultStartWait
	if p.stub != nil && p.stub.RequestTimeout() > 0 {
		wait = p.stub.RequestTimeout() / 2
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
		log.Debugf("NRI: container %s not added within %s, continuing asynchronously", container.GetId(), wait)
	}
	return nil
}

func (p *nriPlugin) StopContainer(_ context.Context, _ *api.PodSandbox, container *api.Container) ([]*api.ContainerUpdate, error) {
	p.enqueue(func() {
		p.removeContainer(container.GetId())
	})
	return nil, nil
}

func (p *nriPlugin) RemoveContainer(_ context.Context, _ *api.PodSandbox, container *api.Container) error {
	p.enqueue(func() {
		p.removeContainer(container.GetId())
	})
	return nil
}

func (p *nriPlugin) removeContainer(id string) {
	p.mu.Lock()
	delete(p.containers, id)
	p.mu.Unlock()
	p.cc.RemoveContainer(id)
}

func (p *nriPlugin) addContainer(pod *api.PodSandbox, container *api.Container) bool {
	if pod == nil || container.GetId() == "" {
		log.Warnf("NRI: ignoring container with incomplete metadata: pod=%v container=%q",
			pod != nil, container.GetId())
		return false
	}

	p.mu.Lock()
	runtimeName := p.runtimeName
	p.mu.Unlock()

	pid := container.GetPid()
	if pid == 0 {
		pid = p.containerPidFromRuntime(runtimeName, container.GetId())
	}
	if pid == 0 {
		log.Warnf("NRI: ignoring container %q without PID", container.GetId())
		return false
	}

	c := &Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				RuntimeName:   runtimeName,
				ContainerID:   container.GetId(),
				ContainerName: container.GetName(),
				ContainerPID:  pid,
			},
		},
		K8s: K8sMetadata{
			BasicK8sMetadata: types.BasicK8sMetadata{
				Namespace:     pod.GetNamespace(),
				PodName:       pod.GetName(),
				ContainerName: container.GetName(),
			},
			PodUID:              pod.GetUid(),
			deferOwnerReference: true,
		},
		SandboxId: pod.GetId(),
	}
	if img := container.GetImage(); img != nil {
		// Set by containerd >= 2.4, and by CRI-O with
		// https://github.com/cri-o/cri-o/pull/10528. If name and digest are
		// set, the runtime enricher below does not need a CRI call.
		c.Runtime.ContainerImageName = img.GetName()
		c.Runtime.ContainerImageDigest = img.GetDigest()
		c.Runtime.ContainerImageID = img.GetConfigDigest()
	}
	if resolver, err := ociannotations.NewResolver(runtimeName.String()); err == nil && c.Runtime.ContainerImageName == "" {
		c.Runtime.ContainerImageName = resolver.ContainerImageName(container.GetAnnotations())
	}
	if runtimeName == types.RuntimeNameCrio {
		// Same composed name (k8s_<container>_<pod>_...) as the CRI client.
		if name := container.GetAnnotations()[crioContainerNameAnnotation]; name != "" {
			c.Runtime.ContainerName = name
		}
	}
	// When containerd exposes this marker through NRI, the sandbox labels
	// include image labels. Get pod labels through CRI instead.
	// Fixed by https://github.com/containerd/containerd/pull/14729.
	if _, ok := pod.GetLabels()["io.cri-containerd.kind"]; !ok {
		c.SetPodLabels(cri.FilterPodLabels(pod.GetLabels()))
	}
	if !p.cc.dropOCIConfig ||
		c.K8s.ContainerName == "" ||
		c.K8s.PodName == "" ||
		c.K8s.Namespace == "" ||
		c.Runtime.ContainerImageName == "" {
		if ociConfig, err := ociConfigForContainerFunc(c); err != nil {
			log.Warnf("NRI: getting OCI config for container %s: %s", container.GetId(), err)
		} else {
			c.OciConfig = ociConfig
		}
	}
	p.mu.Lock()
	runtimeClient := p.runtime
	p.mu.Unlock()
	if runtimeClient != nil && !containerRuntimeEnricher(runtimeName, runtimeClient, c, true) {
		return false
	}

	p.cc.AddContainer(c)
	if p.cc.GetContainer(container.GetId()) == nil {
		return false
	}

	p.mu.Lock()
	p.containers[container.GetId()] = struct{}{}
	p.mu.Unlock()
	if !p.cc.k8sEnrichment {
		return true
	}
	// The owner reference can take up to nriOwnerLookupTimeout. Look it up
	// on the deferred queue so it does not delay the next lifecycle events.
	p.enqueueDeferred(func(ctx context.Context) {
		if p.cc.GetContainer(container.GetId()) != c {
			return
		}
		ctx, cancel := context.WithTimeout(ctx, nriOwnerLookupTimeout)
		defer cancel()
		if _, err := c.getOwnerReference(ctx, p.cc.kubeconfigPath); err != nil &&
			!errors.Is(err, context.Canceled) {
			log.Errorf("NRI: failed to get owner reference for container %s: %s", container.GetId(), err)
		}
	})
	return true
}

// containerPidFromRuntime gets the container PID with a CRI ContainerStatus
// call. CRI-O < 1.36.0 does not set the PID in NRI events; it was added by
// https://github.com/cri-o/cri-o/pull/9706. It returns 0 on failure.
func (p *nriPlugin) containerPidFromRuntime(runtimeName types.RuntimeName, id string) uint32 {
	p.mu.Lock()
	runtimeClient := p.runtime
	p.mu.Unlock()
	if runtimeClient == nil {
		// e.g. ig, where the runtime enrichers have the runtime clients
		runtimeClient = p.cc.runtimeClients[runtimeName]
	}
	if runtimeClient == nil {
		return 0
	}
	details, err := runtimeClient.GetContainerDetails(id)
	if err != nil {
		log.Warnf("NRI: getting PID of container %s from %s: %s", id, runtimeName, err)
		return 0
	}
	if details.Pid <= 0 || details.Pid > math.MaxUint32 {
		return 0
	}
	return uint32(details.Pid)
}

func (p *nriPlugin) enqueue(event func()) {
	p.eventsMu.Lock()
	p.events = append(p.events, event)
	p.eventsMu.Unlock()
	select {
	case p.wakeup <- struct{}{}:
	default:
	}
}

func (p *nriPlugin) enqueueDeferred(event func(context.Context)) {
	p.eventsMu.Lock()
	p.deferredEvents = append(p.deferredEvents, event)
	p.eventsMu.Unlock()
	select {
	case p.deferredWakeup <- struct{}{}:
	default:
	}
}

func (p *nriPlugin) run(ctx context.Context) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wakeup:
		}

	drain:
		for {
			p.eventsMu.Lock()
			var event func()
			switch {
			case len(p.events) > 0:
				event = p.events[0]
				p.events[0] = nil
				if len(p.events) == 1 {
					p.events = nil
				} else {
					p.events = p.events[1:]
				}
			default:
				p.eventsMu.Unlock()
				break drain
			}
			p.eventsMu.Unlock()
			event()
		}
	}
}

func (p *nriPlugin) runDeferred(ctx context.Context) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.deferredWakeup:
		}

	drain:
		for {
			p.eventsMu.Lock()
			if len(p.deferredEvents) == 0 {
				p.eventsMu.Unlock()
				break drain
			}
			event := p.deferredEvents[0]
			p.deferredEvents[0] = nil
			if len(p.deferredEvents) == 1 {
				p.deferredEvents = nil
			} else {
				p.deferredEvents = p.deferredEvents[1:]
			}
			p.eventsMu.Unlock()
			event(ctx)
		}
	}
}

func (p *nriPlugin) closeRuntime() {
	p.mu.Lock()
	runtimeClient := p.runtime
	p.runtime = nil
	p.mu.Unlock()
	if runtimeClient != nil {
		if err := runtimeClient.Close(); err != nil {
			log.Warnf("NRI: closing runtime client: %s", err)
		}
	}
}

func (p *nriPlugin) removeAllContainers() {
	p.mu.Lock()
	containers := p.containers
	p.containers = make(map[string]struct{})
	p.mu.Unlock()
	for id := range containers {
		p.cc.RemoveContainer(id)
	}
}

// reconnect starts the stub again each time its connection to the runtime is
// lost, for whatever reason (e.g. runtime restart, or the runtime
// disconnecting the plugin), with an exponential backoff. The known containers
// are kept meanwhile; the Synchronize after reconnecting removes the ones that
// are gone.
func (p *nriPlugin) reconnect(ctx context.Context) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.closed:
		}

		delay := nriReconnectDelay
		for {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			if err := p.stub.Start(ctx); err != nil {
				log.Warnf("NRI: reconnecting: %s", err)
				delay *= 2
				if delay > nriMaxReconnectDelay {
					delay = nriMaxReconnectDelay
				}
				continue
			}
			log.Info("NRI: reconnected")
			break
		}
	}
}
