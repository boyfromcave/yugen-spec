# yugen-models: model checks for the Yugen turnstile, frozen mode and exit (plan step 0.7).
# Two checkers: models/mc.py (stdlib Python) and TLC on tla/ (tla/tlc.py compares them).
# Load rules: one process, nice -n 10.

PY ?= .venv/bin/python
NICE = nice -n 19

.PHONY: check check-python check-tla venv clean $(addprefix check-,turnstile safety exit canary)

venv: $(PY)
$(PY):
	uv venv -q .venv

# Every model: plan configurations must reproduce their findings, fixed ones must be clean.
# Then TLC on the TLA+ encodings, compared with the Python checker (tla/tlc.py).
check: check-python check-tla

check-python: $(PY)
	cd models && $(NICE) ../$(PY) run.py --traces ../out

# TLC needs tools/tla2tools.jar (github.com/tlaplus/tlaplus releases, v1.8.0) and a JDK
# tarball unpacked under tools/ (Temurin 21, macOS aarch64, from api.adoptium.net); both are
# gitignored and nothing is installed system-wide. TLC runs with 1 worker.
check-tla: $(PY)
	@test -f tools/tla2tools.jar || { echo "tools/tla2tools.jar missing: see the comment above check-tla"; exit 1; }
	cd tla && $(NICE) ../$(PY) tlc.py && $(NICE) ../$(PY) sweep_horizon.py
# vectors_tla.py is not run since specification 0.6.0: the safety.json kinds Vectors.tla checks are
# removed with their rules (README.md, "Specification 0.6.0").

check-turnstile check-safety check-exit check-canary: check-%: $(PY)
	cd models && $(NICE) ../$(PY) run.py $* --traces ../out

clean:
	rm -rf out models/__pycache__
