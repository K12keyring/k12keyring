FROM node:24.23.0-alpine

WORKDIR /app
COPY server.js token.js ./
COPY public ./public

ENV PORT=3000
EXPOSE 3000
USER node
CMD ["node", "server.js"]
