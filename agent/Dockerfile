FROM python:3.12-alpine

RUN apk add --no-cache docker-cli iproute2

WORKDIR /opt/labwatch
COPY collector.py /opt/labwatch/collector.py
RUN chmod +x /opt/labwatch/collector.py

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python3", "/opt/labwatch/collector.py"]
