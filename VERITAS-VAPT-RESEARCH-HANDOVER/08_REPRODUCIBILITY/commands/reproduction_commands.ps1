# Exact reproduction commands from repository / 01_SOURCE_CODE root
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval,dataset]"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py
.\.venv\Scripts\python.exe scripts\prepare_dataset_release.py
