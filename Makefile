.PHONY: build fmt lint test check eval demo demo-kernel
PATH := $(CURDIR)/.venv/bin:$(PATH)

build:
	cmake -S core -B core/build --preset release && cmake --build core/build
fmt:
	cd core && find src tests -name '*.?pp' -exec clang-format-18 --dry-run -Werror {} +
lint:
	cmake --build core/build --target tidy || true
	ruff check python
test:
	ctest --test-dir core/build --output-on-failure
	pytest python -q
check:
	./core/build/aw check rules
eval:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy eval corpus
demo:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy demo
demo-kernel:
	sudo env HOME=$(CURDIR)/demo/kernel/fakehome $(CURDIR)/core/build/aw kernel --run bash demo/kernel/fake-agent.sh

e2e-kernel:
	@if [ "$$AGENTWATCH_KERNEL_E2E" = "1" ]; then bash demo/kernel/e2e.sh; else echo "skipped: no CAP_BPF (set AGENTWATCH_KERNEL_E2E=1)"; fi
