FROM mcr.microsoft.com/playwright:v1.58.0-noble

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      labwc \
      seatd \
      fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-*

WORKDIR /build
RUN printf '{"name":"umami-playwright-guest","private":true,"type":"module"}\n' > /build/package.json \
 && npm install --no-audit --no-fund --save-exact @playwright/test@1.58.0 \
 && rm -rf /root/.npm
