FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# The application uses only Python's standard library.
COPY s.py ./s.py
COPY start.sh ./start.sh

RUN chmod 0755 /app/start.sh \
    && mkdir -p /tmp/panel-files \
    && useradd --system --uid 10001 --create-home --home-dir /home/panel panel \
    && chown -R panel:panel /app /tmp/panel-files

USER panel

EXPOSE 8080

CMD ["sh", "/app/start.sh"]
