# The image http.fingerprint (whatweb) runs in (plan items 262, 265; docs/ADR_WHATWEB.md).
#
# Built by build_whatweb_image.sh, which stages the build context: the whatweb source at the
# pinned commit (its commit id and a sha256 of its file list checked before anything is copied)
# and the two gems, each checked against its pinned sha256. Nothing here is fetched: the script
# runs `docker build --network none`, so no RUN step below can reach a network, and the gems are
# installed with --local from the files the script checked.
#
# whatweb runs only in file mode, on one HTTP response the control plane wrote and mounted
# read-only at /work/response.http, in a container with no network (dispatch_fingerprint).

ARG BASE=ruby:3.2-slim
FROM ${BASE}

ARG BASE
ARG WHATWEB_COMMIT=unset

COPY gems/ /tmp/cyberorch-gems/
# public_suffix first: addressable's one runtime dependency (>= 2.0.2, < 8.0). --local resolves
# dependencies only from what is installed or in the directory, never from a remote source.
RUN gem install --local --no-document /tmp/cyberorch-gems/public_suffix-7.1.0.gem \
    && gem install --local --no-document /tmp/cyberorch-gems/addressable-2.10.0.gem \
    && rm -rf /tmp/cyberorch-gems

# The Makefile's layout (PREFIX=/usr): the program and its tree under /usr/share/whatweb, a link
# in /usr/bin. whatweb finds lib/ and plugins/ from __dir__, which follows the link.
COPY whatweb/ /usr/share/whatweb/
RUN chmod -R a+rX,go-w /usr/share/whatweb \
    && ln -s /usr/share/whatweb/whatweb /usr/bin/whatweb \
    && mkdir -p /etc/cyberorch /work /var/empty/whatweb \
    && { echo "whatweb_commit=${WHATWEB_COMMIT}"; \
         echo "base_image=${BASE}"; \
         echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; } \
       > /etc/cyberorch/whatweb-manifest.txt \
    && useradd --system --uid 10001 --no-create-home --home-dir /var/empty/whatweb whatweb

# whatweb puts '.' on its own $LOAD_PATH (whatweb:35), so the directory it runs in is a place it
# loads code from: it is an empty directory of root's, read-only at run time like the rest of the
# root. The response is mounted elsewhere (/work).
USER 10001:10001
ENV HOME=/var/empty/whatweb
WORKDIR /var/empty/whatweb
