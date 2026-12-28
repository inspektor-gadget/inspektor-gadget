// Copyright 2019-2024 The Inspektor Gadget authors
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
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	igtesting "github.com/inspektor-gadget/inspektor-gadget/pkg/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/containers"
	igrunner "github.com/inspektor-gadget/inspektor-gadget/pkg/testing/ig"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/match"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

type traceSNIEvent struct {
	utils.CommonData

	Timestamp string        `json:"timestamp"`
	NetNs     uint64        `json:"netns_id"`
	Proc      utils.Process `json:"proc"`

	Name string `json:"name"`
}

type testCase struct {
	name           string
	containerImage string
	containerCmd   string
	expectedProc   utils.Process
	expectedName   string
	logWorkload    bool
}

func newTraceSNIStep(t *testing.T, tc testCase) (igtesting.TestStep, []igtesting.Option) {
	gadgettesting.RequireEnvironmentVariables(t)
	utils.InitTest(t)

	if utils.CurrentTestComponent == utils.IgLocalTestComponent && utils.Runtime == "containerd" {
		t.Skip("Skipping test as containerd test utils can't use the network")
	}

	containerFactory, err := containers.NewContainerFactory(utils.Runtime)
	require.NoError(t, err, "new container factory")
	containerName := tc.name
	containerImage := tc.containerImage

	var ns string
	containerOpts := []containers.ContainerOption{containers.WithContainerImage(containerImage)}

	if utils.CurrentTestComponent == utils.KubectlGadgetTestComponent {
		ns = utils.GenerateTestNamespaceName(t, tc.name)
		containerOpts = append(containerOpts, containers.WithContainerNamespace(ns))
	}

	testContainer := containerFactory.NewContainer(
		containerName,
		tc.containerCmd,
		containerOpts...,
	)

	testContainer.Start(t)
	t.Cleanup(func() {
		testContainer.Stop(t)
	})

	var runnerOpts []igrunner.Option
	var testingOpts []igtesting.Option
	commonDataOpts := []utils.CommonDataOption{utils.WithContainerImageName(containerImage), utils.WithContainerID(testContainer.ID())}

	switch utils.CurrentTestComponent {
	case utils.IgLocalTestComponent:
		runnerOpts = append(runnerOpts, igrunner.WithFlags(fmt.Sprintf("-r=%s", utils.Runtime), "--timeout=5"))
	case utils.KubectlGadgetTestComponent:
		runnerOpts = append(runnerOpts, igrunner.WithFlags(fmt.Sprintf("-n=%s", ns), "--timeout=5"))
		printLogs := utils.PrintLogsFn(ns)
		if tc.logWorkload {
			printLogs = func(t *testing.T) {
				if t.Failed() {
					utils.PrintLogsFn(ns)(t)
					return
				}
				logs, err := exec.Command("kubectl", "--request-timeout=15s", "-n", ns, "logs", "-l", "run="+containerName, "--tail=-1").CombinedOutput()
				if err != nil {
					t.Logf("Could not read IPv6 workload logs: %v", err)
				}
				t.Log(string(logs))
			}
		}
		testingOpts = append(testingOpts, igtesting.WithCbBeforeCleanup(printLogs))
		commonDataOpts = append(commonDataOpts, utils.WithK8sNamespace(ns))
	}

	runnerOpts = append(runnerOpts, igrunner.WithValidateOutput(
		func(t *testing.T, output string) {
			expectedEntry := &traceSNIEvent{
				CommonData: utils.BuildCommonData(containerName, commonDataOpts...),
				Proc:       tc.expectedProc,
				Name:       tc.expectedName,

				// Check the existence of the following fields
				Timestamp: utils.NormalizedStr,
				NetNs:     utils.NormalizedInt,
			}

			normalize := func(e *traceSNIEvent) {
				utils.NormalizeCommonData(&e.CommonData)
				utils.NormalizeString(&e.Timestamp)
				utils.NormalizeInt(&e.NetNs)
				utils.NormalizeProc(&e.Proc)
			}

			match.MatchEntries(t, match.JSONMultiObjectMode, output, normalize, expectedEntry)
		},
	))

	traceSNICmd := igrunner.New("trace_sni", runnerOpts...)

	return traceSNICmd, testingOpts
}

func TestTraceSNI(t *testing.T) {
	tc := testCase{
		name:           "test-trace-sni",
		containerImage: gadgettesting.BusyBoxImage,
		containerCmd:   "while true; do setuidgid 1000:1111 wget --no-check-certificate -T 2 -q -O /dev/null https://inspektor-gadget.io; sleep 1; done",
		expectedProc:   utils.BuildProc("wget", 1000, 1111),
		expectedName:   "inspektor-gadget.io",
	}

	traceSNICmd, testingOpts := newTraceSNIStep(t, tc)
	igtesting.RunTestSteps([]igtesting.TestStep{traceSNICmd}, t, testingOpts...)
}

func TestTraceSNI_IPv6(t *testing.T) {
	const serverName = "ipv6.inspektor-gadget.io"
	// Use a small TLS 1.2 ClientHello so the SNI fits in one TCP segment.
	const workload = `
set -eu
echo '=== IPv6 loopback diagnostics ==='
ip link show dev lo || true
ip -6 addr show dev lo || true
ip -6 route show table local || true
for iface in lo all default; do
	path="/proc/sys/net/ipv6/conf/$iface/disable_ipv6"
	printf '%s: ' "$path"
	cat "$path" 2>&1 || true
done
echo '=== End IPv6 loopback diagnostics ==='

openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem -out /tmp/cert.pem \
	-days 1 -nodes -subj "/CN=$sni" >/tmp/cert.log 2>&1 || { cat /tmp/cert.log >&2; exit 1; }
ln -s "$(command -v openssl)" /tmp/sni-client
openssl s_server -key /tmp/key.pem -cert /tmp/cert.pem -accept '[::1]:8443' -www -quiet &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT

reported=false
while kill -0 "$server_pid" 2>/dev/null; do
	if timeout 2 /tmp/sni-client s_client -brief -tls1_2 -connect '[::1]:8443' \
		-servername "$sni" -verify_hostname "$sni" -CAfile /tmp/cert.pem \
		-verify_return_error </dev/null >/tmp/client.log 2>&1; then
		if [ "$reported" = false ]; then
			echo "IPv6 TLS handshake succeeded with SNI $sni"
			reported=true
		fi
	else
		cat /tmp/client.log >&2
	fi
	sleep 1
done
wait "$server_pid"
`
	tc := testCase{
		name:           "test-trace-sni-ipv6",
		containerImage: gadgettesting.NetworkMultitoolImage,
		containerCmd:   "sni=" + serverName + workload,
		expectedProc:   utils.BuildProc("sni-client", 0, 0),
		expectedName:   serverName,
		logWorkload:    true,
	}

	traceSNICmd, testingOpts := newTraceSNIStep(t, tc)
	igtesting.RunTestSteps([]igtesting.TestStep{traceSNICmd}, t, testingOpts...)
}
