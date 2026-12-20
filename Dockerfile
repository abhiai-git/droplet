FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV PORT=8080 DROPLET_DB=/data/droplet.db
VOLUME /data
EXPOSE 8080
CMD ["python3","-m","droplet.server"]
