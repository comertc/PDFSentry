.PHONY: backend-check backend-test frontend-check

ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
VENV ?= $(ROOT).venv
BACKEND_BIN := $(VENV)/bin

backend-check:
	cd backend && "$(BACKEND_BIN)/ruff" check . && "$(BACKEND_BIN)/ruff" format --check .

backend-test:
	cd backend && "$(BACKEND_BIN)/pytest"

frontend-check:
	cd frontend && npm run lint && npm test -- --run && npm run build
