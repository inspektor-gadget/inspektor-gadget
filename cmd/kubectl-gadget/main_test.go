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

package main

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	commonutils "github.com/inspektor-gadget/inspektor-gadget/cmd/common/utils"
)

func TestStartupChecks(t *testing.T) {
	tests := []struct {
		name                string
		args                []string
		needGadgetNamespace bool
		checkServerVersion  bool
	}{
		{
			name:                "version",
			args:                []string{"version"},
			needGadgetNamespace: false,
			checkServerVersion:  true,
		},
		{
			name:                "deploy after root flag with value",
			args:                []string{"-n", "default", "deploy"},
			needGadgetNamespace: false,
			checkServerVersion:  true,
		},
		{
			name:                "catalog search for version",
			args:                []string{"catalog", "list", "version"},
			needGadgetNamespace: true,
			checkServerVersion:  false,
		},
		{
			name:                "catalog search for deploy after root flag with value",
			args:                []string{"-n", "default", "catalog", "list", "deploy"},
			needGadgetNamespace: true,
			checkServerVersion:  false,
		},
		{
			name:                "run gadget named like a command",
			args:                []string{"run", "version"},
			needGadgetNamespace: true,
			checkServerVersion:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "kubectl-gadget"}
			cmd.PersistentFlags().StringP("namespace", "n", "", "")
			require.NoError(t, commonutils.ParseEarlyFlags(cmd, tt.args))

			needGadgetNamespace, checkServerVersion := startupChecks(cmd)
			require.Equal(t, tt.needGadgetNamespace, needGadgetNamespace)
			require.Equal(t, tt.checkServerVersion, checkServerVersion)
		})
	}
}
