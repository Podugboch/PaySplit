.PHONY: build test race vet lint run-api run-worker docker-up docker-down migrate

build:
	go build ./...

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

lint: vet

# Loads .env (if present) into the environment, like docker compose does.
run-api:
	@set -a; [ -f .env ] && . ./.env; set +a; go run ./cmd/api

run-worker:
	@set -a; [ -f .env ] && . ./.env; set +a; go run ./cmd/worker

docker-up:
	docker compose up --build

docker-down:
	docker compose down

migrate:
	@echo "Migrations run automatically at API startup (AUTO_MIGRATE=true)."
