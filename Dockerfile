FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY faultline/ ./faultline/
COPY tests/ ./tests/
COPY benchmarks/ ./benchmarks/

EXPOSE 8000

CMD ["uvicorn", "faultline.server:app", "--host", "0.0.0.0", "--port", "8000"]
