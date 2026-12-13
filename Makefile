.PHONY: verify generate-corpus clean

NODE_BIN := /opt/homebrew/opt/node@22/bin

verify:
	PATH="$(NODE_BIN):$$PATH" npm run verify

generate-corpus:
	PATH="$(NODE_BIN):$$PATH" npm run generate:corpus

clean:
	rm -rf dist coverage .vitest
