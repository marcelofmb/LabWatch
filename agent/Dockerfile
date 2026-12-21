FROM python:3.12-alpine

RUN apk add --no-cache docker-cli iproute2 \
  && addgroup -S labwatch \
  && adduser -S -G labwatch -H -D labwatch \
  && mkdir -p /var/lib/labwatch \
  && chown -R labwatch:labwatch /var/lib/labwatch \
  && chmod 700 /var/lib/labwatch

WORKDIR /opt/labwatch
COPY collector.py /opt/labwatch/collector.py
RUN chmod 755 /opt/labwatch/collector.py

ENV PYTHONUNBUFFERED=1

USER labwatch

ENTRYPOINT ["python3", "/opt/labwatch/collector.py"]
