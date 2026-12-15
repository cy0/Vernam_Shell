FROM python:3.12-slim

# We need iputils-ping for the command-injection challenge to actually
# execute the diagnostic command (otherwise `ping` won't be found and
# participants can't probe with ?host=127.0.0.1;id either).
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py shell.html ./

# Create the data dir; init_db() populates it on first run.
RUN mkdir -p /app/data /app/static

# Drop privileges. Note: command-injection challenge will run as this
# user — exactly what we want, since the container is the trust boundary.
RUN useradd -r -u 1001 -m vernam && chown -R vernam:vernam /app
USER vernam

EXPOSE 8000

# uvicorn directly, no extra wrappers.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
