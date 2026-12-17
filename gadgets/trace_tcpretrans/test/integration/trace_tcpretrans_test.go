// Copyright 2024 The Inspektor Gadget authors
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
	"testing"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	igtesting "github.com/inspektor-gadget/inspektor-gadget/pkg/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/containers"
	igrunner "github.com/inspektor-gadget/inspektor-gadget/pkg/testing/ig"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/match"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

type traceTCPretransEvent struct {
	utils.CommonData

	Timestamp string        `json:"timestamp"`
	NetNs     uint64        `json:"netns_id"`
	Proc      utils.Process `json:"proc"`

	Type string           `json:"type"`
	Src  utils.L4Endpoint `json:"src"`
	Dst  utils.L4Endpoint `json:"dst"`
}

func TestTraceTCPretrans(t *testing.T) {
	gadgettesting.RequireEnvironmentVariables(t)
	utils.InitTest(t)

	// Run ig directly and use a privileged Docker container to inject packet loss.
	if utils.CurrentTestComponent != utils.IgLocalTestComponent || utils.Runtime != "docker" {
		t.Skip("The retransmission test requires local Docker")
	}

	const containerName = "test-trace-tcpretrans"
	const containerImage = gadgettesting.NetworkMultitoolImage
	const workload = "tc qdisc add dev eth0 root netem drop 30% && while true; do wget --no-check-certificate -q -O /dev/null https://1.1.1.1; sleep 0.1; done"
	testContainer := (&containers.DockerManager{}).NewContainer(
		containerName,
		workload,
		containers.WithContainerImage(containerImage),
		containers.WithPrivileged(),
	)
	testContainer.Start(t)
	t.Cleanup(func() {
		testContainer.Stop(t)
	})
	traceTCPCmd := igrunner.New("trace_tcpretrans",
		igrunner.WithFlags("-r=docker", "--timeout=5"),
		igrunner.WithValidateOutput(func(t *testing.T, output string) {
			expectedEntries := &traceTCPretransEvent{
				CommonData: utils.BuildCommonData(containerName, utils.WithContainerImageName(containerImage), utils.WithContainerID(testContainer.ID())),
				Proc:       utils.BuildProc("wget", 0, 0),
				Src: utils.L4Endpoint{
					Addr:    utils.NormalizedStr,
					Version: 4,
					Port:    utils.NormalizedInt,
					Proto:   "TCP",
				},
				Dst: utils.L4Endpoint{
					Addr:    utils.NormalizedStr,
					Version: 4,
					Port:    443,
					Proto:   "TCP",
				},
				Type: "RETRANS",

				Timestamp: utils.NormalizedStr,
				NetNs:     utils.NormalizedInt,
			}

			normalize := func(e *traceTCPretransEvent) {
				utils.NormalizeCommonData(&e.CommonData)
				utils.NormalizeString(&e.Timestamp)
				utils.NormalizeInt(&e.NetNs)
				utils.NormalizeProc(&e.Proc)
				utils.NormalizeString(&e.Src.Addr)
				utils.NormalizeInt(&e.Src.Port)

				if e.Dst.Addr != "1.1.1.1" && e.Dst.Addr != "1.0.0.1" {
					t.Fatalf("unexpected destination address: %s", e.Dst.Addr)
				}
				utils.NormalizeString(&e.Dst.Addr)
			}
			match.MatchEntries(t, match.JSONMultiObjectMode, output, normalize, expectedEntries)
		}),
	)

	igtesting.RunTestSteps([]igtesting.TestStep{traceTCPCmd}, t)
}
