PYTHON ?= python
API_PORT ?= 8000
DASHBOARD_PORT ?= 8501

.PHONY: setup train api dashboard eval test clean

setup:
	$(PYTHON) -m pip install -r requirements.txt

train:
	$(PYTHON) -m ml.train

api:
	$(PYTHON) -m uvicorn app.main:app --host 127.0.0.1 --port $(API_PORT)

dashboard:
	$(PYTHON) -m streamlit run dashboard/app.py --server.port $(DASHBOARD_PORT) --server.headless true

eval:
	$(PYTHON) -m redteam.run_eval

test:
	$(PYTHON) -m pytest -v tests/
