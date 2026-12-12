module trace_tls

go 1.26.3

// Only needed by in-tree gadgets
replace github.com/inspektor-gadget/inspektor-gadget => ../../../

require (
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.61.0
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
