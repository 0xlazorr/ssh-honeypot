FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN useradd -r -s /bin/false honeypot && pip install --no-cache-dir -r requirements.txt
COPY logger.py honeypot.py analyzer.py __main__.py ./
RUN mkdir -p /app/logs && chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 2222
VOLUME ["/app/logs"]
CMD ["python3", "honeypot.py"]
