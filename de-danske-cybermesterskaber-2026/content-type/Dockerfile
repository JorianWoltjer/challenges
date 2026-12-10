FROM python:3.14-alpine3.22

WORKDIR /app

RUN apk add --no-cache chromium chromium-chromedriver \
    && rm -rf /var/cache/apk/*

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app /app

ENV PYTHONUNBUFFERED=1
EXPOSE 5000

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "2", "--access-logfile", "-", "main:app"]
