.PHONY: install lint format test sample

install:
	uv sync

lint:
	uv run ruff check .
	uv run ruff format --check .

format:
	uv run ruff check --fix .
	uv run ruff format .

test:
	uv run pytest

# Rebuild the committed sample report from synthetic data (documentation addresses only).
sample:
	uv run python -c "from honeylab.sample import write_sample; write_sample()"
