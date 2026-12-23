#!/bin/sh
set -e
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2
black --check dejennings tests tools
pylint --fail-under=10 dejennings tests tools
pysayme check --behaviour
pytest tests -n auto --dist=worksteal -q --cov=dejennings --cov-fail-under=85
