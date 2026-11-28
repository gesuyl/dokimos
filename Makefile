.PHONY: test lint format fixture-static fixture-run

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy dokimos

format:
	uv run ruff format .
	uv run ruff check --fix .

fixture-static:
	@./scripts/check_fixture_static.sh

fixture-run:
	@./scripts/check_fixture_vm.sh
