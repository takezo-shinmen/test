# Multi-stage image: build the React client, then serve it from the FastAPI server.
FROM node:22.14.0-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
ARG VITE_REGISTRY_ADDRESS=
ARG VITE_REGISTRY_CHAIN_ID=11155111
ARG VITE_SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
ARG VITE_IPFS_GATEWAYS=https://ipfs.io/ipfs,https://dweb.link/ipfs
ENV VITE_REGISTRY_ADDRESS=$VITE_REGISTRY_ADDRESS \
    VITE_REGISTRY_CHAIN_ID=$VITE_REGISTRY_CHAIN_ID \
    VITE_SEPOLIA_RPC_URL=$VITE_SEPOLIA_RPC_URL \
    VITE_IPFS_GATEWAYS=$VITE_IPFS_GATEWAYS
RUN npm run build

FROM python:3.11.9-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=web /web/dist ./web
ENV QMAIL_WEB_DIR=/app/web QMAIL_AUTO_CREATE_SCHEMA=0
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
