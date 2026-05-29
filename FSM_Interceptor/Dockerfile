FROM python:3.11-slim

WORKDIR /app

COPY FSM_Interceptor/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY FSM_Interceptor/ /app/
COPY common/ /app/common/

RUN mkdir -p /app/logs

EXPOSE 36422

CMD ["python", "-u", "FSM_Interceptor.py"]
