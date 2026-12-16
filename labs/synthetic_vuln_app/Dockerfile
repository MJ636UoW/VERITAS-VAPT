FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py

ENV LAB_BIND_HOST=0.0.0.0
ENV LAB_PORT=8089
ENV LAB_STATE_PROFILE=v1_vulnerable

EXPOSE 8089
CMD ["python", "/app/server.py"]
