DNSTESTER_IMAGE ?= "ghcr.io/inspektor-gadget/dnstester:main"
CONTAINER_RUNTIME ?= docker
PODMAN_SOCKET ?= /run/podman/podman.sock

# build
build:
	make -C $(shell pwd)/../../.. ig


# test

TEST_TARGETS = \
	test-containerd \
	test-docker \
	test-podman

.PHONY: test-all
test-all: $(TEST_TARGETS)

test: test-$(CONTAINER_RUNTIME)

# INTEGRATION_TESTS_PARAMS can be used to pass additional parameters locally e.g
# INTEGRATION_TESTS_PARAMS="-test.run TestFilterByContainerName" make -C integration/ig/non-k8s test-docker
test-%: build
	test-podman: TEST_ENV = DOCKER_HOST=unix://$(PODMAN_SOCKET)
test-%: build
	cp ../../../ig-linux-amd64 ig
	go test -c -o ./ig-docker-integration.test ./...
	sudo env $(TEST_ENV) ./ig-docker-integration.test -test.v -test.timeout 30m -integration -runtime $* -dnstester-image $(DNSTESTER_IMAGE) $${INTEGRATION_TESTS_PARAMS}
	rm -f ./ig-docker-integration.test ./ig
	
