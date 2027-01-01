FROM antithesishq/bombadil:0.9.0

USER root
# Chromium 158's LocalNetworkAccessChecks blocks plain HTTP subresources to
# private cluster IPs (10.0.0.x); wrap chromium so `bombadil browser test`
# disables that check while keeping Bombadil's own managed-browser lifecycle.
RUN mkdir -p /usr/lib /usr/local/bin /tmp/bombadil \
 && chmod 1777 /tmp/bombadil \
 && printf '#!/bin/sh\nexec /bin/chromium --disable-features=LocalNetworkAccessChecks "$@"\n' > /usr/local/bin/chromium-lna \
 && chmod +x /usr/local/bin/chromium-lna
USER browser

ENV CHROME=/usr/local/bin/chromium-lna
