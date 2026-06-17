FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    git \
    graphviz \
    ca-certificates \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy
RUN wget -qO- https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

COPY . /app
RUN pip install --no-cache-dir /app

RUN useradd -m guardian
USER guardian

ENTRYPOINT ["code-guardian", "scan"]
