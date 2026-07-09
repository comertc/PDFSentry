.PHONY: backend-check backend-test frontend-check

backend-check:
	cd backend && ruff check . && ruff format --check .

backend-test:
	cd backend && pytest

frontend-check:
	cd frontend && npm run lint && npm test -- --run && npm run build

