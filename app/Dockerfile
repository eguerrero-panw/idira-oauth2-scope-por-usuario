FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 9001
CMD ["gunicorn", "-b", "0.0.0.0:9001", "-w", "2", "-k", "gthread", "--threads", "4", "--access-logfile", "-", "app:app"]
