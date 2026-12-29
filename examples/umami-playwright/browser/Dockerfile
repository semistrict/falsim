FROM mcr.microsoft.com/playwright:v1.58.0-noble

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      labwc \
      seatd \
      fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-*
