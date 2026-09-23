FROM python:3.11-alpine

LABEL maintainer="Cyber Security Projects"
LABEL description="High-performance Python Port Scanner and Defensive Security Audit Suite"

WORKDIR /app

# Copy application files
COPY port_scanner.py .
COPY web_server.py .
COPY web/ ./web/
COPY README.md .

# Expose Web Dashboard Port
EXPOSE 5000

# Default command: Launch Web Server GUI
ENTRYPOINT ["python", "web_server.py", "--port", "5000"]
