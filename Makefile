.DEFAULT_GOAL := help

# ── Setup ────────────────────────────────────────────────────────────────────

.PHONY: install
install: ## Install all dependencies (including dev)
	poetry install --with dev

.PHONY: lock
lock: ## Regenerate poetry.lock
	poetry lock

# ── Quality ──────────────────────────────────────────────────────────────────

.PHONY: lint
lint: ## Run ruff linter
	poetry run ruff check .

.PHONY: lint-fix
lint-fix: ## Run ruff linter with auto-fix
	poetry run ruff check --fix .

.PHONY: format
format: ## Format code with ruff
	poetry run ruff format .

.PHONY: format-check
format-check: ## Check formatting without modifying files
	poetry run ruff format --check .

# ── Testing ──────────────────────────────────────────────────────────────────

.PHONY: test
test: ## Run test suite
	poetry run pytest -v --tb=short

.PHONY: test-cov
test-cov: ## Run tests with coverage report
	poetry run pytest -v --tb=short --cov=ai_sec_scan --cov-report=term-missing

# ── CI (mirrors GitHub Actions) ─────────────────────────────────────────────

.PHONY: ci
ci: lint test ## Run full CI pipeline locally (lint + test)

# ── Run ──────────────────────────────────────────────────────────────────────

.PHONY: scan
scan: ## Run scanner (usage: make scan TARGET=https://example.com)
	poetry run ai-sec-scan scan $(TARGET)

.PHONY: worker
worker: ## Start background worker
	poetry run ai-sec-worker

# ── Cleanup ──────────────────────────────────────────────────────────────────

.PHONY: clean
clean: ## Remove build artifacts and caches
	rm -rf dist/ build/ *.egg-info .pytest_cache .ruff_cache htmlcov .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

# ── Help ─────────────────────────────────────────────────────────────────────

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'
