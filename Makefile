ARCH ?= arm64
BUILDER_IMAGE ?= velox-os-builder:latest
KERNEL_VERSION ?= 6.12.119

.PHONY: builder kernel image disk all all-multiarch run-qemu smoke-test vpc-lab test-uefi test-auth-ha test-x86_64 sbom benchmark clean

builder:
	docker build -t $(BUILDER_IMAGE) -f builder/Dockerfile builder

ensure-builder:
	@docker image inspect $(BUILDER_IMAGE) >/dev/null 2>&1 || $(MAKE) builder

kernel: ensure-builder
	docker run --rm \
		-v "$(CURDIR):/workspace" \
		-v velox-kernel-cache:/var/cache/velox-kernel \
		-e ARCH_TARGET=$(ARCH) \
		-e KERNEL_VERSION=$(KERNEL_VERSION) \
		$(BUILDER_IMAGE) \
		bash /workspace/builder/build-kernel.sh

image: ensure-builder
	docker run --rm \
		-v "$(CURDIR):/workspace" \
		-v velox-cargo-cache:/usr/local/cargo/registry \
		-e ARCH_TARGET=$(ARCH) \
		$(BUILDER_IMAGE) \
		bash /workspace/builder/build-image.sh

disk: ensure-builder
	docker run --rm \
		-v "$(CURDIR):/workspace" \
		-e ARCH_TARGET=$(ARCH) \
		$(BUILDER_IMAGE) \
		bash /workspace/builder/build-ami-disk.sh

all: kernel image disk

all-multiarch:
	$(MAKE) all ARCH=arm64
	$(MAKE) all ARCH=x86_64

run-qemu:
	bash scripts/run-qemu.sh

smoke-test:
	bash scripts/smoke-test.sh

vpc-lab:
	python3 scripts/vpc-lab.py

test-uefi:
	bash scripts/test-uefi-cloud.sh

test-auth-ha:
	python3 scripts/test-auth-ha.py

test-x86_64:
	bash scripts/test-x86_64.sh

sbom:
	python3 scripts/generate-sbom.py

benchmark:
	cargo build --manifest-path tools/velox-bench/Cargo.toml --release
	@if [ ! -f build/baseline-alpine/vmlinuz ]; then \
		docker run --rm -v "$(CURDIR):/workspace" alpine:3.21 sh /workspace/builder/build-baseline-alpine.sh; \
	fi
	python3 scripts/benchmark.py

clean:
	rm -rf build target
