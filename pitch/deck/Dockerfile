# Static server for the pitch decks (pitch.blazperic.com, deployed by Dokploy on push to main).
# / serves pitch-3.html; the other decks stay at their file names.
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY . /usr/share/nginx/html
RUN rm -f /usr/share/nginx/html/Dockerfile /usr/share/nginx/html/nginx.conf /usr/share/nginx/html/.dockerignore
EXPOSE 80
