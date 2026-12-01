.PHONY: setup test eval demo data
setup:
	pip install -r requirements.txt
data:
	python scripts/make_dataset.py
test:
	python -m pytest -q tests
eval:
	python scripts/mini_eval.py --llm mock
demo:
	streamlit run app.py
