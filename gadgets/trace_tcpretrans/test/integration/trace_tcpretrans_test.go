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

// Drop traffic to the loopback listener until ss reports a retransmitted SYN.
const loopbackRetransmission = `exec timeout 20 /bin/sh -e <<'RETRANSMIT'
printf 'ok\n' > /tmp/index.html
httpd -p 127.0.0.1:18080 -h /tmp
test -n "$(ss -Hlnt '( sport = :18080 )')" || { echo "HTTP listener did not start" >&2; exit 1; }
tc qdisc add dev lo clsact
tc filter add dev lo egress protocol ip u32 \
	match ip protocol 6 0xff match ip dport 18080 0xffff action drop
wget --no-proxy --timeout=15 --tries=1 -O /dev/null http://127.0.0.1:18080/ &
client=$!
for i in $(seq 1 8); do
	if ss -Hnti state syn-sent '( dport = :18080 )' | grep -Eq 'retrans:[0-9]+/[1-9][0-9]*'; then
		tc qdisc del dev lo clsact
		wait "$client"
		echo 'SYN retransmission confirmed'
		exit 0
	fi
	sleep 1
done
echo 'Fixture did not generate a SYN retransmission' >&2
exit 1
RETRANSMIT
`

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
		t.Skip("The retransmission fixture requires local Docker")
	}

	const containerName = "test-trace-tcpretrans"
	const containerImage = gadgettesting.NetworkMultitoolImage
	testContainer := (&containers.DockerManager{}).NewContainer(
		containerName,
		loopbackRetransmission,
		containers.WithContainerImage(containerImage),
		containers.WithPrivileged(),
		containers.WithExpectedExitCode(0),
	)
	traceTCPCmd := igrunner.New("trace_tcpretrans",
		igrunner.WithFlags("-r=docker", "--containername="+containerName),
		igrunner.WithStartAndStop(),
		igrunner.WithValidateOutput(func(t *testing.T, output string) {
			if t.Failed() {
				return
			}
			expectedEntries := &traceTCPretransEvent{
				CommonData: utils.BuildCommonData(containerName, utils.WithContainerImageName(containerImage), utils.WithContainerID(testContainer.ID())),
				Proc:       utils.BuildProc("wget", 0, 0),
				Src: utils.L4Endpoint{
					Addr:    "127.0.0.1",
					Version: 4,
					Port:    utils.NormalizedInt,
					Proto:   "TCP",
				},
				Dst: utils.L4Endpoint{
					Addr:    "127.0.0.1",
					Version: 4,
					Port:    18080,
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
				utils.NormalizeInt(&e.Src.Port)
			}
			match.MatchEntries(t, match.JSONMultiObjectMode, output, normalize, expectedEntries)
		}),
	)

	igtesting.RunTestSteps([]igtesting.TestStep{traceTCPCmd, testContainer}, t)
}
