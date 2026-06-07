FROM python:3.12-slim
WORKDIR /app
COPY . .
EXPOSE 22 8080 6379
CMD ["python", "-m", "http.server", "8080"]
