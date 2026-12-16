FROM python:3.11-slim
WORKDIR /app
RUN useradd --create-home appuser
COPY . .
USER appuser
CMD ["uvicorn", "services.api.server:app", "--port", "8080"]
