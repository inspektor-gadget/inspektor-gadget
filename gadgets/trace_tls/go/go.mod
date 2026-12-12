module trace_tls

go 1.26.3

// Only needed by in-tree gadgets
replace github.com/inspektor-gadget/inspektor-gadget => ../../../

require (
	// Version doesn't matter because of the replace directive below.
	github.com/inspektor-gadget/inspektor-gadget v0.0.0
	github.com/stretchr/testify v1.12.1
	github.com/tetratelabs/wazero v1.12.0
	golang.org/x/crypto v0.61.0
)

require (
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
