# PostgreSQL for development and tests, without gosu. That program is only needed to switch away
# from root, it has known security problems, and this container never runs as root.
FROM postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
RUN rm /usr/local/bin/gosu
USER postgres
