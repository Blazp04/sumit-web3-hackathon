# BreachZero — web app (React + Vite), served by nginx.
# Build context: spi_hackathon/web/
# nginx proxies /api (including the server-sent event streams) to the API container named in
# $API_UPSTREAM (e.g. http://breachzero-api:8787), so the browser only ever talks to one origin.

FROM node:22-bookworm-slim AS build
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.29-alpine
ENV API_UPSTREAM=http://breachzero-api:8787
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /web/dist /usr/share/nginx/html
EXPOSE 80
