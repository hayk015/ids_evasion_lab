FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev

COPY server.ts tsconfig.json ./
COPY src ./src
COPY frontend ./frontend
COPY snort_rules ./snort_rules

RUN mkdir -p /app/logs

EXPOSE 3000

ENV PORT=3000
CMD ["node", "server.ts"]
