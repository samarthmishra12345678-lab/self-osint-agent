FROM python:3.11-slim

WORKDIR /app

# Install basic system network/metadata utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    whois \
    dnsutils \
    libimage-exiftool-perl \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Optional: Install Python passive CLI OSINT tools for extended local/server runs
RUN pip install --no-cache-dir sherlock-project holehe || true

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
