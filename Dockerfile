FROM python:3.10-slim

RUN apt-get update && apt-get install -y nmap && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml .
COPY src/ /app/src/
COPY noctua/ /app/noctua/
# We need to make sure the package is installed so the noctua command works
RUN pip install --no-cache-dir -e .

ENTRYPOINT ["noctua"]
CMD ["--help"]
