FROM node:24.23.0-alpine

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.js saml.js ./
COPY public ./public

ENV PORT=3001
EXPOSE 3001
USER node
CMD ["node", "server.js"]
