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

package tests

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils"
	igtesting "github.com/inspektor-gadget/inspektor-gadget/pkg/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/containers"
	igrunner "github.com/inspektor-gadget/inspektor-gadget/pkg/testing/ig"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/match"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type traceTLSEvent struct {
	utils.CommonData

	Comm       string `json:"comm"`
	ClientAddr string `json:"client_addr"`
	ClientPort uint16 `json:"client_port"`
	ServerAddr string `json:"server_addr"`
	ServerPort uint16 `json:"server_port"`

	Role             string `json:"role"`
	SNI              string `json:"sni"`
	Version          string `json:"version"`
	KeyExchangeGroup string `json:"key_exchange_group"`
	PQKeyExchange    bool   `json:"pq_key_exchange"`
	CertVisibility   string `json:"cert_visibility"`
	Complete         bool   `json:"complete"`
}

const (
	// The image must ship OpenSSL >= 3.5, which offers the X25519MLKEM768 hybrid
	// key exchange by default. Set TEST_TLS_IMAGE to use another image.
	DefaultImage = "docker.io/alpine/openssl:3.5.4"

	serverPort = 8443
	serverName = "example.test"
)

func TestTraceTLS(t *testing.T) {
	t.Parallel()

	gadgettesting.RequireEnvironmentVariables(t)
	utils.InitTest(t)

	if utils.CurrentTestComponent == utils.IgLocalTestComponent && utils.Runtime == "containerd" {
		t.Skip("Skipping test as containerd test utils can't use the network")
	}

	image := os.Getenv("TEST_TLS_IMAGE")
	if image == "" {
		image = DefaultImage
	}

	containerFactory, err := containers.NewContainerFactory(utils.Runtime)
	require.NoError(t, err, "new container factory")

	const (
		serverContainerName   = "test-trace-tls-server"
		client13ContainerName = "test-trace-tls-client13"
		client12ContainerName = "test-trace-tls-client12"
	)

	var nsTest string
	containerOpts := []containers.ContainerOption{containers.WithContainerImage(image)}

	if utils.CurrentTestComponent == utils.KubectlGadgetTestComponent {
		nsTest = utils.GenerateTestNamespaceName(t, "test-trace-tls")
		testutils.CreateK8sNamespace(t, nsTest)

		containerOpts = append(containerOpts,
			containers.WithContainerNamespace(nsTest),
			containers.WithUseExistingNamespace(),
		)
	}

	serverCmd := fmt.Sprintf("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=%s "+
		"-keyout /tmp/key.pem -out /tmp/cert.pem 2>/dev/null && "+
		"openssl s_server -accept %d -cert /tmp/cert.pem -key /tmp/key.pem -www >/dev/null 2>&1",
		serverName, serverPort)
	serverContainer := containerFactory.NewContainer(serverContainerName, serverCmd, containerOpts...)
	serverContainer.Start(t)
	t.Cleanup(func() {
		serverContainer.Stop(t)
	})
	serverIP := serverContainer.IP()

	clientCmd := func(versionFlag string) string {
		return fmt.Sprintf("while true; do openssl s_client -connect %s:%d -servername %s %s "+
			"</dev/null >/dev/null 2>&1; sleep 1; done", serverIP, serverPort, serverName, versionFlag)
	}
	client13Container := containerFactory.NewContainer(client13ContainerName, clientCmd("-tls1_3"), containerOpts...)
	client13Container.Start(t)
	t.Cleanup(func() {
		client13Container.Stop(t)
	})
	client12Container := containerFactory.NewContainer(client12ContainerName, clientCmd("-tls1_2"), containerOpts...)
	client12Container.Start(t)
	t.Cleanup(func() {
		client12Container.Stop(t)
	})

	var runnerOpts []igrunner.Option
	var testingOpts []igtesting.Option
	normalizeContainerImageName := false

	// commonDataOpts returns the options building the expected CommonData of a container.
	var commonDataOpts func(id string) []utils.CommonDataOption

	switch utils.CurrentTestComponent {
	case utils.IgLocalTestComponent:
		// TODO: skip validation of ContainerImageName because of https://github.com/inspektor-gadget/inspektor-gadget/issues/4104
		normalizeContainerImageName = true
		commonDataOpts = func(id string) []utils.CommonDataOption {
			return []utils.CommonDataOption{
				utils.WithContainerID(id),
				utils.WithContainerImageName(utils.NormalizedStr),
			}
		}
		runnerOpts = append(runnerOpts, igrunner.WithFlags(fmt.Sprintf("-r=%s", utils.Runtime), "--timeout=10"))
	case utils.KubectlGadgetTestComponent:
		runnerOpts = append(runnerOpts, igrunner.WithFlags(fmt.Sprintf("-n=%s", nsTest), "--timeout=10"))
		testingOpts = append(testingOpts, igtesting.WithCbBeforeCleanup(utils.PrintLogsFn(nsTest)))
		containerImageName := image
		if utils.ContainerRuntime == eventtypes.RuntimeNameCrio.String() {
			// See the same workaround in the trace_dns integration test
			// (cri-o/cri-o#9615).
			//
			// TODO: Remove this workaround when the minimum CRI-O version is 1.36.
			containerImageName = utils.NormalizedStr
			normalizeContainerImageName = true
		}
		commonDataOpts = func(id string) []utils.CommonDataOption {
			return []utils.CommonDataOption{
				utils.WithContainerID(id),
				utils.WithK8sNamespace(nsTest),
				utils.WithContainerImageName(containerImageName),
			}
		}
	}

	runnerOpts = append(runnerOpts, igrunner.WithValidateOutput(
		func(t *testing.T, output string) {
			clientEvent := func(name, id, ip, version, group string, pq bool, certs string) *traceTLSEvent {
				return &traceTLSEvent{
					CommonData: utils.BuildCommonData(name, commonDataOpts(id)...),
					Comm:       "openssl",
					ClientAddr: ip,
					ClientPort: utils.NormalizedInt,
					ServerAddr: serverIP,
					ServerPort: serverPort,

					Role:             "client",
					SNI:              serverName,
					Version:          version,
					KeyExchangeGroup: group,
					PQKeyExchange:    pq,
					CertVisibility:   certs,
					Complete:         true,
				}
			}

			expectedEntries := []*traceTLSEvent{
				// TLS 1.3 client offering and negotiating the post-quantum hybrid group.
				// The certificates are encrypted in TLS 1.3.
				clientEvent(client13ContainerName, client13Container.ID(), client13Container.IP(), "TLS 1.3", "X25519MLKEM768", true, "encrypted_tls13"),
				// TLS 1.2 client: the certificates are sent in plaintext. The key
				// exchange group depends on the OpenSSL defaults, so it is not checked.
				clientEvent(client12ContainerName, client12Container.ID(), client12Container.IP(), "TLS 1.2", utils.NormalizedStr, false, "plaintext"),
				// The server side of the TLS 1.3 connection, seen from the server container.
				{
					CommonData: utils.BuildCommonData(serverContainerName, commonDataOpts(serverContainer.ID())...),
					Comm:       "openssl",
					ClientAddr: client13Container.IP(),
					ClientPort: utils.NormalizedInt,
					ServerAddr: serverIP,
					ServerPort: serverPort,

					Role:             "server",
					SNI:              serverName,
					Version:          "TLS 1.3",
					KeyExchangeGroup: "X25519MLKEM768",
					PQKeyExchange:    true,
					CertVisibility:   "encrypted_tls13",
					Complete:         true,
				},
			}

			normalize := func(e *traceTLSEvent) {
				utils.NormalizeCommonData(&e.CommonData)
				utils.NormalizeInt(&e.ClientPort)
				if e.Version == "TLS 1.2" {
					// The TLS 1.2 key exchange group depends on the OpenSSL defaults.
					utils.NormalizeString(&e.KeyExchangeGroup)
					e.PQKeyExchange = false
				}
				if normalizeContainerImageName {
					utils.NormalizeString(&e.Runtime.ContainerImageName)
				}
			}

			match.MatchEntries(t, match.JSONMultiObjectMode, output, normalize, expectedEntries...)
		},
	))

	traceTLSCmd := igrunner.New("trace_tls", runnerOpts...)
	igtesting.RunTestSteps([]igtesting.TestStep{traceTLSCmd}, t, testingOpts...)
}
