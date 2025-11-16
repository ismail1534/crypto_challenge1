FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY rsaprivate.pem .
COPY rsapublic.pem .

EXPOSE 1000

CMD ["python", "main.py"]
