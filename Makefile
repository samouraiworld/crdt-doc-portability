.PHONY: help verify lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run corpus verification, converter tests, and loss-report checks"
	@echo "  make lint    - Run TypeScript typecheck and linter"
	@echo "  make clean   - Remove build artifacts and caches"

verify:
	@echo "Phase 1 scaffolding active: specification and implementation plan are ready in spec/v0.1.md and PLAN.md."
	@test -f spec/v0.1.md && test -f PLAN.md

lint:
	@echo "Lint checks will be wired in Milestone M1 (tsc --noEmit + biome/eslint)."

clean:
	rm -rf dist coverage .tsbuildinfo
