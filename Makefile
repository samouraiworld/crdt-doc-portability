.PHONY: help verify generate-corpus clean

NODE_PREFIX := $(shell [ -d /opt/homebrew/opt/node@22/bin ] && printf '/opt/homebrew/opt/node@22/bin:')

help:
	@printf 'Targets:\n  make verify           Run TypeScript typecheck, Vitest + fast-check suite, and security mutation gate\n  make generate-corpus  Regenerate corpus/v1 fixtures and CHECKSUMS.sha256\n  make clean            Remove build and coverage artifacts\n'

verify:
	PATH="$(NODE_PREFIX)$$PATH" npm run verify

generate-corpus:
	PATH="$(NODE_PREFIX)$$PATH" npm run generate:corpus

clean:
	rm -rf dist coverage .vitest
