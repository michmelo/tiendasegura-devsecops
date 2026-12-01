FROM python:3.15-slim

WORKDIR /app

# iputils-ping necesario para la ruta /diagnostico
RUN apt-get update && \
    apt-get install -y --no-install-recommends iputils-ping && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

# Crear usuario sin privilegios para ejecutar la aplicación (Principio de Mínimo Privilegio)
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

ENV FLASK_HOST=0.0.0.0
ENV FLASK_PORT=5000
ENV DEBUG_METRICS=1
ENV PYTHONUNBUFFERED=1

EXPOSE 5000

CMD ["python", "app.py"]
