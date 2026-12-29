FROM node:latest
ENV API_SECRET=hardcoded-build-secret
USER root
WORKDIR /app
COPY . .
CMD ["node", "app.js"]
