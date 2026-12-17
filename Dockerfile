# Freehand's browser interface as a hosted web service (`freehand web --hosted`), as render.yaml deploys it.
# See docs/render.md. For running Freehand in a container on your own machine, see docs/container.md instead.
FROM python:3.12-slim

# What the model's commands most often reach for. Add your projects' own tools here (nodejs, build-essential, ...).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates openssh-client procps \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /opt/freehand
COPY pyproject.toml uv.lock README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src ./src
# The locked dependencies and the `hosted` extra (the sign-in's ES256), on the image's own Python
RUN UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 \
    uv sync --locked --no-editable --extra hosted --python /usr/local/bin/python3 \
 && rm -rf /root/.cache

# Home is on the persistent disk, so Freehand's sessions, settings and saved keys, and git's or ssh's own
# configuration, outlive a deploy. Render mounts the disk at /data when the container starts.
ENV PATH="/opt/freehand/.venv/bin:$PATH" \
    HOME=/data/home \
    PORT=10000
EXPOSE 10000
CMD ["sh", "-c", "mkdir -p \"$HOME\" /data/work && cd /data/work && exec freehand web --hosted"]
