FROM python:3.11-slim

WORKDIR /app

COPY Near-RT_RIC/RICNode.py .
COPY common/ /app/common/

EXPOSE 36421

CMD ["python", "-u", "RICNode.py"]
