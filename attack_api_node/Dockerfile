FROM node:22-alpine
WORKDIR /srv
COPY package*.json ./
RUN npm ci --omit=dev
COPY src src
COPY config config
RUN mkdir -p data
EXPOSE 8000
CMD ["node", "src/server.js"]
