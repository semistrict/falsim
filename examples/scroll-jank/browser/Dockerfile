FROM mcr.microsoft.com/playwright/python:v1.58.0-noble

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      labwc \
      seatd \
      fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && pip3 install --no-cache-dir playwright==1.58.0 \
 && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-*
