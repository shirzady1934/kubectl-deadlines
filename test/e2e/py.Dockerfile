# SPDX-License-Identifier: GPL-3.0-or-later
FROM docker.io/library/python:3.13-slim
COPY py/e2e.py /e2e.py
ENTRYPOINT ["python3", "-u", "/e2e.py"]
