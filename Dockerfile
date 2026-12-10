FROM apify/actor-python:3.12

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY .actor ./.actor
COPY src ./src
COPY pyproject.toml README.md glama.json ./

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

CMD ["python3", "-B", "-m", "src.main"]
