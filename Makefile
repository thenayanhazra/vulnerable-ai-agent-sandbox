.PHONY: up down assess assess-local test clean

up:
	docker compose up -d --build

down:
	docker compose down

assess:
	mkdir -p report
	docker run --rm --network host -u "$$(id -u):$$(id -g)" -v "$$PWD:/work" -w /work \
		ghcr.io/thenayanhazra/ai-security-assessment:latest \
		run /work/assessment.yaml --out /work/report

assess-local:
	ai-assess run assessment.yaml --out report

test:
	pytest -v

clean:
	rm -rf report .pytest_cache .ruff_cache
	find . -type d -name "__pycache__" -exec rm -rf {} +
