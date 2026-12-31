# PostgreSQL for development and tests, without gosu. That program is only needed to switch away
# from root, it has known security problems, and this container never runs as root.
FROM postgres:19@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8
RUN rm /usr/local/bin/gosu
USER postgres
