FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY public ./public
COPY views ./views
COPY server.js ./
CMD ["node", "server.js"]
