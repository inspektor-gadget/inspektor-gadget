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

package common

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/config"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/params"
)

// TestSetFlagsForParams checks the documented precedence:
// flag > env > config > default
func TestSetFlagsForParams(t *testing.T) {
	const cfg = "operator:\n  test:\n    foo: fromconfig\n"

	tests := []struct {
		name     string
		args     []string
		config   string
		env      string
		expected string
	}{
		{name: "default", expected: "default"},
		{name: "config only", config: cfg, expected: "fromconfig"},
		{name: "flag wins over config", args: []string{"--foo=fromflag"}, config: cfg, expected: "fromflag"},
		{name: "env wins over config", env: "fromenv", config: cfg, expected: "fromenv"},
		{name: "flag wins over env", args: []string{"--foo=fromflag"}, env: "fromenv", expected: "fromflag"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.config), 0o600))

			oldConfig := config.Config
			t.Cleanup(func() { config.Config = oldConfig })
			config.Config = config.NewWithPath(path)
			require.NoError(t, config.Config.ReadInConfig())

			if tt.env != "" {
				t.Setenv("INSPEKTOR_GADGET_OPERATOR_TEST_FOO", tt.env)
			}

			p := params.ParamDescs{{Key: "foo", DefaultValue: "default"}}.ToParams()
			cmd := &cobra.Command{}
			AddFlags(cmd, p, nil, nil)
			require.NoError(t, cmd.ParseFlags(tt.args))

			require.NoError(t, SetFlagsForParams(cmd, p, config.OperatorKey+".test"))
			require.Equal(t, tt.expected, p.Get("foo").AsString())
		})
	}
}
