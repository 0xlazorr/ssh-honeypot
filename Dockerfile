FROM python:3.12-slim
RUN useradd -r -s /bin/false honeypot && pip install --no-cache-dir paramiko
WORKDIR /app
COPY logger.py honeypot.py analyzer.py ./
RUN mkdir -p /app/logs && chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 2222
VOLUME ["/app/logs"]
CMD ["python3", "-c", "from honeypot import serve; serve()"]
