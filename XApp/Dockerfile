FROM python:3.11-slim

WORKDIR /app

COPY XApp/*.py .
COPY common/ /app/common/

ENV MODE=normal

CMD ["sh", "-c", "python -u XApp_${MODE}.py"]
