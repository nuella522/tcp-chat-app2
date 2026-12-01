FROM python:3.12-slim
WORKDIR /app
COPY server.py authdb.py livekit_calls.py .
COPY web/ /app/web/
ENV CHAT_HOST=0.0.0.0
ENV CHAT_PORT=5000
ENV DB_PATH=/data/messenger.sqlite3
EXPOSE 5000 8080
CMD ["python", "-u", "server.py"]