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

package ebpfoperator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseStatisticsInterval(t *testing.T) {
	interval, err := parseStatisticsInterval("1000ms")
	require.NoError(t, err)
	require.Equal(t, time.Second, interval)

	for _, value := range []string{"0s", "-1s", "bogus"} {
		_, err := parseStatisticsInterval(value)
		require.Error(t, err, "value %q", value)
	}
}
