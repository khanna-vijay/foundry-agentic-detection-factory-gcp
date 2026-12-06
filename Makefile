# Foundry offline reference kit. Nothing here calls Google Cloud.
.PHONY: help sync test lint demo clean

help:   ## list targets
	@grep -hE '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'

sync:   ## install the project and dev tools into .venv
	uv sync

test:   ## run the test suite (offline, deterministic fakes)
	uv run pytest -q

lint:   ## ruff check
	uv run ruff check .

demo:   ## onboard every synthetic source, then run the drift scenario
	uv run foundry demo

clean:  ## remove caches
	rm -rf .pytest_cache .ruff_cache build dist
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
