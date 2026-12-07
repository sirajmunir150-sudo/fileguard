.PHONY: setup data test lint dev docker-up
setup:
	python -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements.txt
	cd frontend && npm install
data:
	cd backend && python -m app.data_gen
test:
	cd backend && pytest -q
	cd frontend && npm test
lint:
	cd backend && ruff check app tests
	cd frontend && npm run lint

dev:
	cd backend && python -m uvicorn app.main:app --host 0.0.0.0 --reload & cd frontend && npm run dev

docker-up:
	docker compose up --build
